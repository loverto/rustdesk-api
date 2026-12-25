package service

import (
    "context"
    "errors"
    "time"

    jwtv5 "github.com/golang-jwt/jwt/v5"
    appjwt "github.com/lejianwen/rustdesk-api/v2/lib/jwt"
    "github.com/lejianwen/rustdesk-api/v2/model"
    "gorm.io/gorm"
)

// This resolver is deliberately in-process only. It is suitable for an
// authenticated, private signaling adapter after a separate review. No HTTP
// route or peer connection authorization is granted by this method.
var ErrP2PIdentityDenied = errors.New("device identity unavailable")

type P2PDeviceIdentity struct {
    UserID     uint
    DeviceID   string
    DeviceUUID string
}

// ResolveP2PDeviceIdentity uses the stock client's existing signed or newly issued opaque login
// token and the management API's existing login-to-device binding. Unlike
// a user-only JWT check, it refuses ambiguous, revoked, expired, disabled,
// unregistered, or reassigned identities. It does not prove endpoint or
// recipient consent, and must not be used as such.
func ResolveP2PDeviceIdentity(
    ctx context.Context, db *gorm.DB, signingKey []byte, token string, now time.Time,
) (P2PDeviceIdentity, error) {
    var identity P2PDeviceIdentity
    if db == nil || token == "" || len(token) > 4096 {
        return identity, ErrP2PIdentityDenied
    }

    var signedAccount uint
    if len(signingKey) > 0 {
        claims := &appjwt.UserClaims{}
        parsed, err := jwtv5.ParseWithClaims(token, claims, func(_ *jwtv5.Token) (interface{}, error) {
            return signingKey, nil
        }, jwtv5.WithValidMethods([]string{"HS256"}),
           jwtv5.WithExpirationRequired(),
           jwtv5.WithTimeFunc(func() time.Time { return now }))
        if err != nil || parsed == nil || !parsed.Valid || claims.UserId == 0 {
            return identity, ErrP2PIdentityDenied
        }
        signedAccount = claims.UserId
    } else if !hasStrongOpaqueFormat(token) {
        // Legacy opaque tokens keep their existing login/relay behavior.
        // Only the newer high-entropy format can opt into this resolver.
        return identity, ErrP2PIdentityDenied
    }

    type binding struct {
        UserId     uint   `gorm:"column:user_id"`
        DeviceId   string `gorm:"column:device_id"`
        DeviceUuid string `gorm:"column:device_uuid"`
    }

    err := db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
        var matches []binding
        result := tx.Model(&model.UserToken{}).
            Distinct("user_id", "device_id", "device_uuid").
            Where("token = ? AND expired_at > ?", token, now.Unix()).
            Limit(2).Find(&matches)
        if result.Error != nil || len(matches) != 1 {
            return ErrP2PIdentityDenied
        }
        b := matches[0]
        if b.UserId == 0 || (signedAccount != 0 && b.UserId != signedAccount) || b.DeviceId == "" || b.DeviceUuid == "" {
            return ErrP2PIdentityDenied
        }

        var enabled int64
        if err := tx.Model(&model.User{}).
            Where("id = ? AND status = ?", b.UserId, model.COMMON_STATUS_ENABLE).
            Count(&enabled).Error; err != nil || enabled != 1 {
            return ErrP2PIdentityDenied
        }

        var devices []struct {
            UserId uint
        }
        result = tx.Model(&model.Peer{}).Select("user_id").
            Where("id = ? AND uuid = ?", b.DeviceId, b.DeviceUuid).
            Limit(2).Find(&devices)
        if result.Error != nil || len(devices) != 1 || devices[0].UserId != b.UserId {
            return ErrP2PIdentityDenied
        }

        identity = P2PDeviceIdentity{UserID: b.UserId, DeviceID: b.DeviceId, DeviceUUID: b.DeviceUuid}
        return nil
    })
    if err != nil {
        return P2PDeviceIdentity{}, ErrP2PIdentityDenied
    }
    return identity, nil
}
