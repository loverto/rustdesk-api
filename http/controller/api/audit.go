package api

import (
    "errors"
    "net/http"

    "github.com/gin-gonic/gin"
    "github.com/gin-gonic/gin/binding"
    request "github.com/lejianwen/rustdesk-api/v2/http/request/api"
    "github.com/lejianwen/rustdesk-api/v2/service"
)

type Audit struct {}

// Audit events are the exception to the management API JSON success envelope:
// the existing RustDesk client acknowledges an empty 2xx body.
// Storage failures must not be acknowledged as success.
func auditResult(c *gin.Context, err error) {
    switch {
    case err == nil:
        c.Status(http.StatusOK)
    case errors.Is(err, service.ErrAuditInvalid):
        c.JSON(http.StatusBadRequest, gin.H{"error": "invalid audit event"})
    case errors.Is(err, service.ErrAuditConflict):
        c.JSON(http.StatusConflict, gin.H{"error": "audit event conflict"})
    default:
        c.JSON(http.StatusServiceUnavailable, gin.H{"error": "audit storage unavailable; retry"})
    }
}

// AuditConn
// @Tags 审计
// @Summary 审计连接
// @Description 审计连接
// @Accept json
// @Produce json
// @Param body body request.AuditConnForm true "审计连接"
// @Success 200 {string} string ""
// @Failure 503 {object} response.ErrorResponse
// @Router /audit/conn [post]
func (a *Audit) AuditConn(c *gin.Context) {
    af := &request.AuditConnForm{}
    if err := c.ShouldBindBodyWith(af, binding.JSON); err != nil {
        auditResult(c, service.ErrAuditInvalid)
        return
    }
    auditResult(c, service.AllService.AuditService.RecordAuditConn(af.ToAuditConn(), af.Nonce))
}

// AuditFile
// @Tags 审计
// @Summary 审计文件
// @Description 审计文件
// @Accept json
// @Produce json
// @Param body body request.AuditFileForm true "审计文件"
// @Success 200 {string} string ""
// @Failure 503 {object} response.ErrorResponse
// @Router /audit/file [post]
func (a *Audit) AuditFile(c *gin.Context) {
    af := &request.AuditFileForm{}
    if err := c.ShouldBindBodyWith(af, binding.JSON); err != nil {
        auditResult(c, service.ErrAuditInvalid)
        return
    }
    auditResult(c, service.AllService.AuditService.RecordAuditFile(af.ToAuditFile(), af.Nonce))
}
