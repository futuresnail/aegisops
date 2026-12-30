package alert

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"ops-monitor/server/internal/crypto"
	"ops-monitor/server/internal/model"

	"gorm.io/gorm"
)

type Engine struct {
	db         *gorm.DB
	encryptKey string
	httpClient *http.Client
}

func NewEngine(db *gorm.DB, encryptKey string) *Engine {
	return &Engine{
		db:         db,
		encryptKey: encryptKey,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

type ChannelConfig struct {
	WebhookURL    string   `json:"webhook_url,omitempty"`
	SMTPHost      string   `json:"smtp_host,omitempty"`
	SMTPPort      int      `json:"smtp_port,omitempty"`
	SMTPUser      string   `json:"smtp_user,omitempty"`
	SMTPPass      string   `json:"smtp_pass,omitempty"`
	MailTo        []string `json:"mail_to,omitempty"`
	SecretID      string   `json:"secret_id,omitempty"`
	SecretKey     string   `json:"secret_key,omitempty"`
	SmsSdkAppID   string   `json:"sms_sdk_app_id,omitempty"`
	SignName      string   `json:"sign_name,omitempty"`
	TemplateID    string   `json:"template_id,omitempty"`
	PhoneNumbers  []string `json:"phone_numbers,omitempty"`
}

func (e *Engine) Fire(nodeID uint, nodeName, severity, category, title, detail string) {
	event := model.AlertEvent{
		NodeID:   nodeID,
		NodeName: nodeName,
		Severity: severity,
		Category: category,
		Title:    title,
		Detail:   detail,
		Status:   "firing",
		FiredAt:  time.Now(),
	}

	var channels []model.AlertChannel
	e.db.Where("enabled = ?", true).Find(&channels)

	var notified []string
	for _, ch := range channels {
		// Route Tencent SMS only for P1 critical alerts to control cost
		if ch.Type == "tencent_sms" && severity != "P1" {
			continue
		}
		if err := e.SendToChannel(&ch, severity, title, detail); err != nil {
			log.Printf("[ALERT] send via %s (%s) failed: %v", ch.Name, ch.Type, err)
		} else {
			notified = append(notified, ch.Name)
		}
	}
	event.NotifiedBy = strings.Join(notified, ", ")
	e.db.Create(&event)
}

func (e *Engine) SendToChannel(ch *model.AlertChannel, severity, title, detail string) error {
	plain, err := crypto.DecryptAESGCM(e.encryptKey, ch.ConfigEnc)
	if err != nil {
		return fmt.Errorf("decrypt channel config: %w", err)
	}
	var cfg ChannelConfig
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return fmt.Errorf("unmarshal channel config: %w", err)
	}

	text := fmt.Sprintf("[%s] %s\n时间: %s\n详情: %s",
		severity, title, time.Now().Format("2006-01-02 15:04:05"), detail)

	switch ch.Type {
	case "wecom":
		return e.postJSON(cfg.WebhookURL, map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": fmt.Sprintf("### %s [%s]\n> %s\n> 时间：%s", title, severity, detail, time.Now().Format("15:04:05")),
			},
		})
	case "dingtalk":
		return e.postJSON(cfg.WebhookURL, map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": text},
		})
	case "feishu":
		return e.postJSON(cfg.WebhookURL, map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": text},
		})
	case "smtp":
		return e.sendSMTP(&cfg, fmt.Sprintf("[%s] %s", severity, title), text)
	case "tencent_sms":
		return e.sendTencentSMS(&cfg, title, detail)
	default:
		return fmt.Errorf("unsupported channel type: %s", ch.Type)
	}
}

func (e *Engine) postJSON(url string, body any) error {
	if url == "" {
		return fmt.Errorf("webhook_url is empty")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := e.httpClient.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("webhook status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func (e *Engine) sendSMTP(cfg *ChannelConfig, subject, body string) error {
	if cfg.SMTPHost == "" || len(cfg.MailTo) == 0 {
		return fmt.Errorf("incomplete smtp configuration")
	}
	port := cfg.SMTPPort
	if port == 0 {
		port = 587
	}
	addr := fmt.Sprintf("%s:%d", cfg.SMTPHost, port)
	auth := smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPHost)
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		cfg.SMTPUser, strings.Join(cfg.MailTo, ","), subject, body)
	return smtp.SendMail(addr, auth, cfg.SMTPUser, cfg.MailTo, []byte(msg))
}

// sendTencentSMS calls Tencent Cloud SMS v3 API (SendSms) using TC3-HMAC-SHA256.
func (e *Engine) sendTencentSMS(cfg *ChannelConfig, title, detail string) error {
	if cfg.SecretID == "" || cfg.SecretKey == "" || len(cfg.PhoneNumbers) == 0 {
		return fmt.Errorf("incomplete tencent sms configuration")
	}
	host := "sms.tencentcloudapi.com"
	service := "sms"
	action := "SendSms"
	version := "2021-01-11"
	region := "ap-guangzhou"
	timestamp := time.Now().Unix()
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")

	// Truncate template params to fit SMS template length limits
	p1 := truncateRunes(title, 20)
	p2 := truncateRunes(detail, 30)

	payloadObj := map[string]any{
		"PhoneNumberSet":   cfg.PhoneNumbers,
		"SmsSdkAppId":      cfg.SmsSdkAppID,
		"SignName":         cfg.SignName,
		"TemplateId":       cfg.TemplateID,
		"TemplateParamSet": []string{p1, p2},
	}
	payloadBytes, _ := json.Marshal(payloadObj)
	payload := string(payloadBytes)

	canonicalHeaders := fmt.Sprintf("content-type:application/json; charset=utf-8\nhost:%s\nx-tc-action:%s\n", host, strings.ToLower(action))
	signedHeaders := "content-type;host;x-tc-action"
	hashedPayload := sha256Hex(payload)
	canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, hashedPayload)

	credentialScope := fmt.Sprintf("%s/%s/tc3_request", date, service)
	stringToSign := fmt.Sprintf("TC3-HMAC-SHA256\n%d\n%s\n%s", timestamp, credentialScope, sha256Hex(canonicalRequest))

	secretDate := hmacSHA256([]byte("TC3"+cfg.SecretKey), date)
	secretService := hmacSHA256(secretDate, service)
	secretSigning := hmacSHA256(secretService, "tc3_request")
	signature := hex.EncodeToString(hmacSHA256(secretSigning, stringToSign))

	authHeader := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		cfg.SecretID, credentialScope, signedHeaders, signature)

	req, err := http.NewRequest("POST", "https://"+host, bytes.NewReader(payloadBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Host", host)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(timestamp, 10))
	req.Header.Set("X-TC-Version", version)
	req.Header.Set("X-TC-Region", region)

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("tencent sms status %d: %s", resp.StatusCode, string(b))
	}
	return nil
}

func sha256Hex(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}
