package service

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "time"

    "github.com/lejianwen/rustdesk-api/v2/model"
    "gorm.io/gorm"
    "gorm.io/gorm/clause"
)

var (
    ErrAuditInvalid = errors.New("invalid audit event")
    ErrAuditConflict = errors.New("audit event nonce conflict")
    ErrAuditMissing = errors.New("audit connection not yet recorded")
)

// Record one event transactionally. The client's optional nonce is a
// per-record retry identifier, not a credential or authorization proof.
// A duplicate is acknowledged only after the original transaction committed.
func commitAuditEvent(db *gorm.DB, kind, nonce string, event any, apply func(*gorm.DB) error) error {
    if db == nil {
        return errors.New("audit storage unavailable")
    }
    if len(nonce) > 128 {
        return ErrAuditInvalid
    }
    if nonce == "" {
        // Older clients do not supply a nonce; keep their event handling
        // compatible, but still propagate every storage error.
        return db.Transaction(apply)
    }
    encoded, err := json.Marshal(event)
    if err != nil {
        return err
    }
    key := sha256.Sum256([]byte(kind + "\x00" + nonce))
    fingerprint := sha256.Sum256(encoded)
    receipt := model.AuditReceipt{
        Key: hex.EncodeToString(key[:]),
        PayloadHash: hex.EncodeToString(fingerprint[:]),
    }
    return db.Transaction(func(tx *gorm.DB) error {
        result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt)
        if result.Error != nil {
            return result.Error
        }
        if result.RowsAffected == 0 {
            var committed model.AuditReceipt
            if err := tx.Where(&model.AuditReceipt{Key: receipt.Key}).First(&committed).Error; err != nil {
                return err
            }
            if committed.PayloadHash != receipt.PayloadHash {
                return ErrAuditConflict
            }
            return nil
        }
        return apply(tx)
    })
}

// RecordAuditConn preserves separate new, metadata, and close events.
// The nonce prevents retry duplicates, without collapsing distinct sessions.
func (as *AuditService) RecordAuditConn(event *model.AuditConn, nonce string) error {
    if event == nil || event.PeerId == "" {
        return ErrAuditInvalid
    }
    if event.Action != model.AuditActionNew &&
        event.Action != model.AuditActionClose && event.Action != "" {
        return ErrAuditInvalid
    }
    // Copy the caller's input: GORM fills in database-generated fields on
    // insertion. That mutation must not affect the retry fingerprint.
    record := *event
    return commitAuditEvent(DB, "conn", nonce, event, func(tx *gorm.DB) error {
        if record.Action == model.AuditActionNew {
            return tx.Create(&record).Error
        }
        query := tx.Where("peer_id = ? AND conn_id = ?", record.PeerId, record.ConnId)
        if record.Uuid != "" {
            query = query.Where("uuid = ?", record.Uuid)
        }
        // Resolve a reused connection ID to its most recent record, rather
        // than modifying an old session with the same local ID.
        var existing model.AuditConn
        err := query.Order("id DESC").First(&existing).Error
        if errors.Is(err, gorm.ErrRecordNotFound) {
            return ErrAuditMissing
        }
        if err != nil {
            return err
        }
        if record.Action == model.AuditActionClose {
            if existing.CloseTime != 0 {
                return nil
            }
            return tx.Model(&model.AuditConn{}).
                Where("id = ? AND close_time = ?", existing.Id, 0).
                Update("close_time", time.Now().Unix()).Error
        }
        return tx.Model(&model.AuditConn{}).Where("id = ?", existing.Id).
            Updates(&model.AuditConn{
                FromPeer: record.FromPeer,
                FromName: record.FromName,
                SessionId: record.SessionId,
                Type: record.Type,
            }).Error
    })
}

func (as *AuditService) RecordAuditFile(event *model.AuditFile, nonce string) error {
    if event == nil || event.PeerId == "" {
        return ErrAuditInvalid
    }
    record := *event
    return commitAuditEvent(DB, "file", nonce, event, func(tx *gorm.DB) error {
        return tx.Create(&record).Error
    })
}
