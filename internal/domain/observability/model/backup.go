package model

import (
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	BackupScheduleOff    = "off"
	BackupScheduleDaily  = "daily"
	BackupScheduleWeekly = "weekly"

	BackupTargetLocal = "local"
	BackupTargetS3    = "s3"

	BackupKindManual    = "manual"
	BackupKindScheduled = "scheduled"

	BackupStatusCompleted = "completed"
	BackupStatusFailed    = "failed"
)

// BackupConfig governs scheduled and manual encrypted backups to local disk and/or S3-compatible storage.
type BackupConfig struct {
	Enabled             bool
	Schedule            string
	LocalDir            string
	RetentionCount      int
	IncludeGatewayPKI   bool
	EncryptedPassphrase string
	S3Enabled           bool
	S3Endpoint          string
	S3Region            string
	S3Bucket            string
	S3Prefix            string
	S3AccessKeyID       string
	S3EncryptedSecret   string
	S3PathStyle         bool
}

// BackupConfigView is the sanitized API view of BackupConfig (never exposes secrets/passphrases).
type BackupConfigView struct {
	Enabled              bool
	Schedule             string
	LocalDir             string
	RetentionCount       int
	IncludeGatewayPKI    bool
	HasPassphrase        bool
	S3Enabled            bool
	S3Endpoint           string
	S3Region             string
	S3Bucket             string
	S3Prefix             string
	S3AccessKeyID        string
	HasS3Secret          bool
	S3PathStyle          bool
	EncryptionConfigured bool
}

// NormalizeAndValidate checks BackupConfig bounds and schedule enum.
func (c *BackupConfig) NormalizeAndValidate() error {
	c.Schedule = strings.ToLower(strings.TrimSpace(c.Schedule))
	if c.Schedule == "" {
		c.Schedule = BackupScheduleOff
	}
	switch c.Schedule {
	case BackupScheduleOff, BackupScheduleDaily, BackupScheduleWeekly:
	default:
		return sharederr.ErrValidation.WithMessage("备份周期须为 off / daily / weekly")
	}
	c.LocalDir = strings.TrimSpace(c.LocalDir)
	if c.RetentionCount == 0 {
		c.RetentionCount = 7
	}
	if c.RetentionCount < 1 || c.RetentionCount > 90 {
		return sharederr.ErrValidation.WithMessage("备份保留份数须在 1–90 之间")
	}
	c.S3Endpoint = strings.TrimSpace(c.S3Endpoint)
	c.S3Region = strings.TrimSpace(c.S3Region)
	c.S3Bucket = strings.TrimSpace(c.S3Bucket)
	c.S3Prefix = strings.TrimSpace(c.S3Prefix)
	c.S3AccessKeyID = strings.TrimSpace(c.S3AccessKeyID)
	return nil
}

// BackupRecord records metadata of one completed or failed encrypted backup archive.
type BackupRecord struct {
	ID            string
	Kind          string
	Target        string
	Location      string
	SizeBytes     int64
	SHA256        string
	PolicyVersion uint64
	Status        string
	Error         string
	CreatedBy     string
	CreatedAt     time.Time
}
