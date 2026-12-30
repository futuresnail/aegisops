package model

import "time"

// EmailReportConfig stores SMTP settings and daily automated PDF report schedule.
// SMTPPassEnc is encrypted with AES-256-GCM and NEVER returned in API responses.
type EmailReportConfig struct {
	ID              uint       `gorm:"primaryKey" json:"id"`
	SMTPHost        string     `gorm:"size:128" json:"smtp_host"`
	SMTPPort        int        `gorm:"default:465" json:"smtp_port"`
	SMTPUser        string     `gorm:"size:128" json:"smtp_user"`
	SMTPPassEnc     string     `gorm:"type:text" json:"-"`
	UseTLS          bool       `gorm:"default:true" json:"use_tls"`
	Recipients      string     `gorm:"type:text" json:"recipients"` // comma-separated bound email addresses
	DailyEnabled    bool       `gorm:"default:false" json:"daily_enabled"`
	SendHour        int        `gorm:"default:8" json:"send_hour"`
	SendMinute      int        `gorm:"default:0" json:"send_minute"`
	IncludeSections string     `gorm:"size:255;default:nodes,access,backups,domains,alerts" json:"include_sections"`
	LastSentDate    string     `gorm:"size:16" json:"last_sent_date"` // YYYY-MM-DD deduplication
	LastSentAt      *time.Time `json:"last_sent_at"`
	LastStatus      string     `gorm:"size:32" json:"last_status"` // ok, failed
	LastError       string     `gorm:"size:255" json:"last_error"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type DailyReportLog struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	ReportDate  string    `gorm:"size:16;index" json:"report_date"`
	Filename    string    `gorm:"size:128" json:"filename"`
	Recipients  string    `gorm:"type:text" json:"recipients"`
	SizeBytes   int       `json:"size_bytes"`
	TriggerType string    `gorm:"size:24" json:"trigger_type"` // scheduled, manual
	Status      string    `gorm:"size:24" json:"status"`       // sent, failed
	ErrorMsg    string    `gorm:"type:text" json:"error_msg"`
	SentAt      time.Time `gorm:"index" json:"sent_at"`
}
