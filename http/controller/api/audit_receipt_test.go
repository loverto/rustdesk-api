package api

import (
    "net/http"
    "net/http/httptest"
    "path/filepath"
    "strings"
    "sync"
    "testing"

    "github.com/gin-gonic/gin"
    "github.com/lejianwen/rustdesk-api/v2/model"
    "github.com/lejianwen/rustdesk-api/v2/service"
    "gorm.io/driver/sqlite"
    "gorm.io/gorm"
)

func newAuditFixture(t *testing.T) (*gin.Engine, *gorm.DB) {
    t.Helper()
    db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "audit-test.db")), &gorm.Config{})
    if err != nil {
        t.Fatal(err)
    }
    sqlDB, err := db.DB()
    if err != nil {
        t.Fatal(err)
    }
    sqlDB.SetMaxOpenConns(1)
    if err := db.AutoMigrate(&model.AuditConn{}, &model.AuditFile{}, &model.AuditReceipt{}); err != nil {
        t.Fatal(err)
    }
    prevDB, prevService := service.DB, service.AllService
    service.DB = db
    service.AllService = &service.Service{AuditService: &service.AuditService{}}
    t.Cleanup(func() {
        service.DB, service.AllService = prevDB, prevService
        sqlDB.Close()
    })
    gin.SetMode(gin.TestMode)
    router := gin.New()
    a := &Audit{}
    router.POST("/api/audit/conn", a.AuditConn)
    router.POST("/api/audit/file", a.AuditFile)
    return router, db
}

func auditPost(router *gin.Engine, path, body string) *httptest.ResponseRecorder {
    req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
    req.Header.Set("Content-Type", "application/json")
    res := httptest.NewRecorder()
    router.ServeHTTP(res, req)
    return res
}

func auditCount(t *testing.T, db *gorm.DB, target any, expected int64) {
    t.Helper()
    var count int64
    if err := db.Model(target).Count(&count).Error; err != nil {
        t.Fatal(err)
    }
    if count != expected {
        t.Fatalf("got count %d, want %d", count, expected)
    }
}

func assertAuditAck(t *testing.T, r *httptest.ResponseRecorder) {
    t.Helper()
    if r.Code != http.StatusOK || r.Body.Len() != 0 {
        t.Fatalf("expected stock client empty 200; got %d, %q", r.Code, r.Body.String())
    }
}

const newEvent = `{"action":"new","id":"synthetic-peer","uuid":"synthetic-device","conn_id":71,"ip":"2001:db8::1","nonce":"synthetic-new-1"}`

func TestAuditReceiptDuplicateAndDistinctSessions(t *testing.T) {
    r, db := newAuditFixture(t)
    for i := 0; i < 3; i++ {
        assertAuditAck(t, auditPost(r, "/api/audit/conn", newEvent))
    }
    auditCount(t, db, &model.AuditConn{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 1)
    // Separate nonce is a distinct audit event even with a reused local ID.
    assertAuditAck(t, auditPost(r, "/api/audit/conn",
        strings.Replace(newEvent, "synthetic-new-1", "synthetic-new-2", 1)))
    auditCount(t, db, &model.AuditConn{}, 2)
}

func TestAuditReceiptConcurrentRetries(t *testing.T) {
    r, db := newAuditFixture(t)
    const count = 12
    results := make(chan *httptest.ResponseRecorder, count)
    var wg sync.WaitGroup
    for i := 0; i < count; i++ {
        wg.Add(1)
        go func() {
            defer wg.Done()
            results <- auditPost(r, "/api/audit/conn", newEvent)
        }()
    }
    wg.Wait()
    close(results)
    for res := range results {
        assertAuditAck(t, res)
    }
    auditCount(t, db, &model.AuditConn{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 1)
}

func TestAuditReceiptConflictingPayloadRejected(t *testing.T) {
    r, db := newAuditFixture(t)
    assertAuditAck(t, auditPost(r, "/api/audit/conn", newEvent))
    changed := strings.Replace(newEvent, "2001:db8::1", "2001:db8::2", 1)
    res := auditPost(r, "/api/audit/conn", changed)
    if res.Code != http.StatusConflict {
        t.Fatalf("got status %d", res.Code)
    }
    auditCount(t, db, &model.AuditConn{}, 1)
}

func TestAuditReceiptStorageFailureRollsBack(t *testing.T) {
    r, db := newAuditFixture(t)
    // This database is synthetic and isolated in t.TempDir().
    if err := db.Migrator().DropTable(&model.AuditConn{}); err != nil {
        t.Fatal(err)
    }
    if res := auditPost(r, "/api/audit/conn", newEvent); res.Code != http.StatusServiceUnavailable {
        t.Fatalf("failure falsely acknowledged: %d %s", res.Code, res.Body.String())
    }
    auditCount(t, db, &model.AuditReceipt{}, 0)
    if err := db.AutoMigrate(&model.AuditConn{}); err != nil {
        t.Fatal(err)
    }
    assertAuditAck(t, auditPost(r, "/api/audit/conn", newEvent))
    auditCount(t, db, &model.AuditConn{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 1)
}

func TestAuditReceiptMetadataAndCloseAreSeparateEvents(t *testing.T) {
    r, db := newAuditFixture(t)
    assertAuditAck(t, auditPost(r, "/api/audit/conn", newEvent))
    meta := `{"id":"synthetic-peer","uuid":"synthetic-device","conn_id":71,"peer":["synthetic-other","Test"],"session_id":9,"type":2,"nonce":"synthetic-meta-1"}`
    closed := `{"action":"close","id":"synthetic-peer","uuid":"synthetic-device","conn_id":71,"session_id":9,"nonce":"synthetic-close-1"}`
    for i := 0; i < 2; i++ {
        assertAuditAck(t, auditPost(r, "/api/audit/conn", meta))
        assertAuditAck(t, auditPost(r, "/api/audit/conn", closed))
    }
    var entry model.AuditConn
    if err := db.First(&entry).Error; err != nil {
        t.Fatal(err)
    }
    if entry.FromPeer != "synthetic-other" || entry.SessionId != "9" || entry.CloseTime == 0 || entry.Type != 2 {
        t.Fatalf("metadata/close missing")
    }
    auditCount(t, db, &model.AuditConn{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 3)
}

func TestAuditReceiptOutOfOrderEventNotAcknowledged(t *testing.T) {
    r, db := newAuditFixture(t)
    closed := `{"action":"close","id":"synthetic-peer","uuid":"synthetic-device","conn_id":71,"nonce":"synthetic-close-1"}`
    if res := auditPost(r, "/api/audit/conn", closed); res.Code != http.StatusServiceUnavailable {
        t.Fatalf("missing connection acknowledged: %d", res.Code)
    }
    auditCount(t, db, &model.AuditReceipt{}, 0)
    assertAuditAck(t, auditPost(r, "/api/audit/conn", newEvent))
    assertAuditAck(t, auditPost(r, "/api/audit/conn", closed))
    auditCount(t, db, &model.AuditReceipt{}, 2)
}

func TestAuditReceiptLegacyAndFileCompatibility(t *testing.T) {
    r, db := newAuditFixture(t)
    legacy := `{"action":"new","id":"legacy-synthetic","conn_id":8}`
    assertAuditAck(t, auditPost(r, "/api/audit/conn", legacy))
    auditCount(t, db, &model.AuditConn{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 0)
    file := `{"id":"synthetic-peer","uuid":"synthetic-device","peer_id":"other","info":"{\"ip\":\"2001:db8::1\",\"name\":\"test\",\"num\":1}","is_file":true,"path":"synthetic.txt","nonce":"synthetic-file-1"}`
    for i := 0; i < 3; i++ {
        assertAuditAck(t, auditPost(r, "/api/audit/file", file))
    }
    auditCount(t, db, &model.AuditFile{}, 1)
    auditCount(t, db, &model.AuditReceipt{}, 1)
}

func TestAuditReceiptInvalidInputNotAcknowledged(t *testing.T) {
    r, db := newAuditFixture(t)
    for _, body := range []string{`{`, `{"action":"unsupported","id":"synthetic-peer"}`, `{"action":"new","id":""}`} {
        if res := auditPost(r, "/api/audit/conn", body); res.Code != http.StatusBadRequest {
            t.Fatalf("invalid input acknowledged: %d", res.Code)
        }
    }
    auditCount(t, db, &model.AuditReceipt{}, 0)
    auditCount(t, db, &model.AuditConn{}, 0)
}
