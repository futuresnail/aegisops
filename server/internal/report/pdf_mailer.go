package report

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"time"
)

type DailySummaryData struct {
	ReportDate     string
	GeneratedAt    string
	TotalNodes     int
	OnlineNodes    int
	AvgCPU         float64
	AvgMem         float64
	ActiveGrants   int
	HealthyBackups int
	TotalBackups   int
	TotalDomains   int
	ExpiringTLS    int
	FiringAlerts   int
	Highlights     []string
}

type SMTPSettings struct {
	Host       string
	Port       int
	User       string
	Pass       string
	UseTLS     bool
	Recipients []string
}

// GenerateDailyPDF produces a valid, self-contained PDF 1.4 document using pure Go stdlib
// (zero external binaries like Chrome or wkhtmltopdf required).
func GenerateDailyPDF(data DailySummaryData) []byte {
	lines := []string{
		"AegisOps Daily Infrastructure & Security Report",
		fmt.Sprintf("Report Date: %s   |   Generated: %s", data.ReportDate, data.GeneratedAt),
		"------------------------------------------------------------------------",
		fmt.Sprintf("1. Multi-Cloud Nodes    : %d / %d Online   (Avg CPU: %.1f%%, Avg Mem: %.1f%%)", data.OnlineNodes, data.TotalNodes, data.AvgCPU, data.AvgMem),
		fmt.Sprintf("2. Zero-Trust Access    : %d Active IP Allowlist Entries", data.ActiveGrants),
		fmt.Sprintf("3. Ransomware Backups   : %d / %d Healthy (Write-Only Object Storage)", data.HealthyBackups, data.TotalBackups),
		fmt.Sprintf("4. Domains & TLS Certs  : %d Managed Domains  (%d Expiring TLS Certs)", data.TotalDomains, data.ExpiringTLS),
		fmt.Sprintf("5. Alerts & Intrusion   : %d Firing Alerts Requiring Attention", data.FiringAlerts),
		"------------------------------------------------------------------------",
		"Key Findings & Action Items:",
	}
	if len(data.Highlights) == 0 {
		lines = append(lines, "  - All monitored servers, backups, certificates, and firewalls are healthy.")
	} else {
		for _, h := range data.Highlights {
			lines = append(lines, "  - "+sanitizePDFText(h))
		}
	}
	lines = append(lines,
		"------------------------------------------------------------------------",
		"Generated automatically by AegisOps Center (Read-Only Daily Audit Summary).",
	)

	var stream bytes.Buffer
	stream.WriteString("BT\n/F1 12 Tf\n50 760 Td\n18 TL\n")
	for i, l := range lines {
		if i == 0 {
			stream.WriteString("/F1 16 Tf\n")
		} else if i == 1 {
			stream.WriteString("/F1 10 Tf\n")
		} else if i == 3 {
			stream.WriteString("/F1 11 Tf\n")
		}
		stream.WriteString(fmt.Sprintf("(%s) Tj T*\n", escapePDFString(l)))
	}
	stream.WriteString("ET\n")
	streamBytes := stream.Bytes()

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, 6)

	writeObj := func(id int, body string) {
		offsets[id] = pdf.Len()
		pdf.WriteString(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", id, body))
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(streamBytes), string(streamBytes)))

	xrefPos := pdf.Len()
	pdf.WriteString("xref\n0 6\n0000000000 65535 f \n")
	for i := 1; i <= 5; i++ {
		pdf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	pdf.WriteString(fmt.Sprintf("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefPos))
	return pdf.Bytes()
}

// SendPDFEmail delivers a multipart/mixed MIME email with the PDF report attached.
// Supports both implicit TLS (port 465, e.g. QQ/Exmail) and STARTTLS (port 587).
func SendPDFEmail(cfg SMTPSettings, subject, textBody, filename string, pdfData []byte) error {
	if cfg.Host == "" || cfg.User == "" || len(cfg.Recipients) == 0 {
		return fmt.Errorf("SMTP 配置或收件人邮箱不完整")
	}
	port := cfg.Port
	if port <= 0 {
		port = 465
	}

	boundary := fmt.Sprintf("AEGIS_OPS_%d", time.Now().UnixNano())
	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: %s\r\n", cfg.User))
	msg.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(cfg.Recipients, ", ")))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%s\r\n\r\n", boundary))

	// Text part
	msg.WriteString(fmt.Sprintf("--%s\r\n", boundary))
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	msg.WriteString(textBody + "\r\n\r\n")

	// PDF attachment part (if provided)
	if len(pdfData) > 0 && filename != "" {
		msg.WriteString(fmt.Sprintf("--%s\r\n", boundary))
		msg.WriteString(fmt.Sprintf("Content-Type: application/pdf; name=\"%s\"\r\n", filename))
		msg.WriteString("Content-Transfer-Encoding: base64\r\n")
		msg.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", filename))
		b64 := base64.StdEncoding.EncodeToString(pdfData)
		for i := 0; i < len(b64); i += 76 {
			end := i + 76
			if end > len(b64) {
				end = len(b64)
			}
			msg.WriteString(b64[i:end] + "\r\n")
		}
	}
	msg.WriteString(fmt.Sprintf("--%s--\r\n", boundary))

	addr := fmt.Sprintf("%s:%d", cfg.Host, port)
	auth := smtp.PlainAuth("", cfg.User, cfg.Pass, cfg.Host)

	if cfg.UseTLS && port == 465 {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 12 * time.Second}, "tcp", addr, &tls.Config{
			ServerName: cfg.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			return fmt.Errorf("SMTP TLS 连接失败: %w", err)
		}
		client, err := smtp.NewClient(conn, cfg.Host)
		if err != nil {
			return err
		}
		defer client.Close()
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP 认证失败: %w", err)
		}
		if err := client.Mail(cfg.User); err != nil {
			return err
		}
		for _, rcpt := range cfg.Recipients {
			if err := client.Rcpt(strings.TrimSpace(rcpt)); err != nil {
				return err
			}
		}
		w, err := client.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write(msg.Bytes()); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return client.Quit()
	}

	return smtp.SendMail(addr, auth, cfg.User, cfg.Recipients, msg.Bytes())
}

func escapePDFString(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	return s
}

func sanitizePDFText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r <= 126 {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}
