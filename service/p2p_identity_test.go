package service

import (
    "context"
    "errors"
    "path/filepath"
    "strings"
    "testing"
    "time"

    jwtv5 "github.com/golang-jwt/jwt/v5"
    appjwt "github.com/lejianwen/rustdesk-api/v2/lib/jwt"
    "github.com/lejianwen/rustdesk-api/v2/model"
    "gorm.io/driver/sqlite"
    "gorm.io/gorm"
)

type p2pIdentityFixture struct {
    db *gorm.DB
    key []byte
    now time.Time
    token string
    user uint
}

func signedP2PTestToken(t *testing.T, key []byte, user uint, expiration time.Time) string {
    t.Helper()
    claims := appjwt.UserClaims{
        UserId: user,
        RegisteredClaims: jwtv5.RegisteredClaims{ExpiresAt: jwtv5.NewNumericDate(expiration)},
    }
    value, err := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, claims).SignedString(key)
    if err != nil { t.Fatal(err) }
    return value
}

func newP2PIdentityFixture(t *testing.T) p2pIdentityFixture {
    t.Helper()
    db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "p2p-identity.db")), &gorm.Config{
        DisableForeignKeyConstraintWhenMigrating: true,
    })
    if err != nil { t.Fatal(err) }
    sqlDB, err := db.DB()
    if err != nil { t.Fatal(err) }
    sqlDB.SetMaxOpenConns(1)
    t.Cleanup(func(){ sqlDB.Close() })
    if err := db.AutoMigrate(&model.User{}, &model.UserToken{}, &model.Peer{}); err != nil { t.Fatal(err) }

    admin := false
    user := model.User{Username:"synthetic-owner", IsAdmin:&admin, Status:model.COMMON_STATUS_ENABLE}
    if err := db.Create(&user).Error; err != nil { t.Fatal(err) }
    f := p2pIdentityFixture{db:db, key:[]byte("synthetic-only-signing-key-32-bytes"), now:time.Now().Truncate(time.Second), user:user.Id}
    f.token = signedP2PTestToken(t, f.key, f.user, f.now.Add(time.Hour))
    if err := db.Create(&model.Peer{Id:"synthetic-device", Uuid:"synthetic-uuid", UserId:f.user}).Error; err != nil { t.Fatal(err) }
    if err := db.Create(&model.UserToken{Token:f.token, UserId:f.user, DeviceId:"synthetic-device", DeviceUuid:"synthetic-uuid", ExpiredAt:f.now.Add(time.Hour).Unix()}).Error; err != nil { t.Fatal(err) }
    return f
}

func (f p2pIdentityFixture) resolve() (P2PDeviceIdentity, error) {
    return ResolveP2PDeviceIdentity(context.Background(),f.db,f.key,f.token,f.now)
}

func requireP2PDenied(t *testing.T, f p2pIdentityFixture) {
    t.Helper()
    identity, err := f.resolve()
    if !errors.Is(err, ErrP2PIdentityDenied) || identity != (P2PDeviceIdentity{}) {
        t.Fatalf("identity unexpectedly resolved: %v", err)
    }
}

func TestP2PIdentityExistingStockTokenBindsRegisteredDevice(t *testing.T) {
    f := newP2PIdentityFixture(t)
    got, err := f.resolve()
    if err != nil || got.UserID != f.user || got.DeviceID != "synthetic-device" || got.DeviceUUID != "synthetic-uuid" {
        t.Fatalf("valid registered identity not resolved: %v", err)
    }
}

func TestP2PIdentityMissingInvalidOrExpiredSignatureDenied(t *testing.T) {
    for _, test := range []string{"missing-key", "invalid", "expired"} {
        t.Run(test,func(t *testing.T){
            f := newP2PIdentityFixture(t)
            switch test {
            case "missing-key": f.key=nil
            case "invalid": f.token="synthetic-invalid-token"
            case "expired": f.now=f.now.Add(2*time.Hour)
            }
            requireP2PDenied(t, f)
        })
    }
}

func TestP2PIdentityRevokedOrExpiredStoredTokenDenied(t *testing.T) {
    for _, test := range []string{"revoked","expired"} {
        t.Run(test,func(t *testing.T){
            f := newP2PIdentityFixture(t)
            q := f.db.Where("user_id = ?", f.user)
            if test=="revoked" {
                if err:=q.Delete(&model.UserToken{}).Error; err!=nil {t.Fatal(err)}
            } else {
                if err:=q.Model(&model.UserToken{}).Update("expired_at",f.now.Unix()).Error; err!=nil {t.Fatal(err)}
            }
            requireP2PDenied(t,f)
        })
    }
}

func TestP2PIdentityDisabledAccountDenied(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    if err:=f.db.Model(&model.User{}).Where("id = ?",f.user).Update("status",model.COMMON_STATUS_DISABLED).Error;err!=nil {t.Fatal(err)}
    requireP2PDenied(t,f)
}

func TestP2PIdentityReassignedOrUnregisteredDeviceDenied(t *testing.T) {
    for _, test:=range []string{"reassigned","unregistered"} {
        t.Run(test,func(t *testing.T){
            f:=newP2PIdentityFixture(t)
            q:=f.db.Where("id = ?","synthetic-device")
            if test=="reassigned" {
                if err:=q.Model(&model.Peer{}).Update("user_id",uint(999)).Error;err!=nil {t.Fatal(err)}
            } else {
                if err:=q.Delete(&model.Peer{}).Error;err!=nil {t.Fatal(err)}
            }
            requireP2PDenied(t,f)
        })
    }
}

func TestP2PIdentityAmbiguousTokenBindingDenied(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    if err:=f.db.Create(&model.UserToken{Token:f.token,UserId:f.user,DeviceId:"synthetic-different",DeviceUuid:"synthetic-different-uuid",ExpiredAt:f.now.Add(time.Hour).Unix()}).Error;err!=nil {t.Fatal(err)}
    requireP2PDenied(t,f)
}

func TestP2PIdentityIdenticalRepeatedBindingPreserved(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    if err:=f.db.Create(&model.UserToken{Token:f.token,UserId:f.user,DeviceId:"synthetic-device",DeviceUuid:"synthetic-uuid",ExpiredAt:f.now.Add(time.Hour).Unix()}).Error;err!=nil {t.Fatal(err)}
    if got,err:=f.resolve();err!=nil || got.DeviceID!="synthetic-device" {t.Fatal("same registered binding unexpectedly denied")}
}

func TestP2PIdentityClaimsMustMatchStoredAccount(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    if err:=f.db.Model(&model.UserToken{}).Where("user_id = ?",f.user).Update("user_id",uint(999)).Error;err!=nil {t.Fatal(err)}
    requireP2PDenied(t,f)
}

func TestP2PIdentityStrongOpaqueBinding(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    token,err:=newOpaqueAccessToken()
    if err!=nil { t.Fatal(err) }
    if err:=f.db.Model(&model.UserToken{}).Where("user_id = ?",f.user).Update("token",token).Error;err!=nil {t.Fatal(err)}
    f.key=nil
    f.token=token
    if got,err:=f.resolve();err!=nil || got.DeviceID!="synthetic-device" || got.UserID!=f.user {t.Fatal("registered opaque token did not resolve")}
}

func TestP2PIdentityLegacyOpaqueDeniedOnlyForNewDirectMode(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    f.key=nil
    f.token="synthetic-legacy-format"
    if err:=f.db.Model(&model.UserToken{}).Where("user_id = ?",f.user).Update("token",f.token).Error;err!=nil {t.Fatal(err)}
    requireP2PDenied(t,f)
    var existing int64
    if err:=f.db.Model(&model.UserToken{}).Where("token = ?",f.token).Count(&existing).Error;err!=nil || existing!=1 {t.Fatal("legacy token record was modified")}
}

func TestP2PIdentityStrongFormatAloneDoesNotAuthorize(t *testing.T) {
    f:=newP2PIdentityFixture(t)
    f.key=nil
    token,err:=newOpaqueAccessToken()
    if err!=nil {t.Fatal(err)}
    f.token=token
    requireP2PDenied(t,f)
}

func TestP2PIdentityOpaqueTokenEntropyAndFailure(t *testing.T) {
    a,err:=newOpaqueAccessToken()
    if err!=nil || !hasStrongOpaqueFormat(a) {t.Fatal("strong token unavailable")}
    b,err:=newOpaqueAccessToken()
    if err!=nil || !hasStrongOpaqueFormat(b) || a==b {t.Fatal("strong token uniqueness check failed")}
    if token,err:=issueOpaqueAccessToken(strings.NewReader("short"));err==nil || token!="" {t.Fatal("random source failure must not issue token")}
}
