package report

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestGenerateDailyPDFAndHTMLChinese(t *testing.T) {
	data := DailySummaryData{
		ReportDate:     "2026-12-31",
		GeneratedAt:    "2026-12-31 16:40:00",
		SiteName:       "海滩云卫 AegisOps",
		ConsoleURL:     "https://ops.haitansoft.com",
		TotalNodes:     2,
		OnlineNodes:    1,
		AvgCPU:         12.4,
		AvgMem:         38.6,
		ActiveGrants:   2,
		HealthyBackups: 2,
		TotalBackups:   2,
		TotalDomains:   2,
		ExpiringTLS:    0,
		FiringAlerts:   0,
		Nodes: []DailyNodeRow{
			{Name: "中心主站", PublicIP: "49.233.15.47", Provider: "腾讯云", Status: "offline", CPUUsage: 0, MemUsage: 0, DiskUsage: 0, AgentVersion: "待接入"},
			{Name: "腾讯云Git", PublicIP: "49.233.79.116", Provider: "腾讯云", Status: "online", CPUUsage: 12.4, MemUsage: 38.6, DiskUsage: 41.2, AgentVersion: "v0.1.2"},
		},
	}

	if fp := findChineseFontPath(); fp != "" {
		if b, err := generateChineseGoPDF(data, fp); err != nil {
			t.Logf("generateChineseGoPDF(%q) err: %v", fp, err)
		} else {
			t.Logf("generateChineseGoPDF(%q) ok, size=%d", fp, len(b))
		}
	}
	pdf := GenerateDailyPDF(data)
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("expected valid PDF header")
	}
	if p := os.Getenv("PREVIEW_PDF_PATH"); p != "" {
		_ = os.WriteFile(p, pdf, 0644)
	}
	t.Logf("generated PDF size=%d bytes, font=%q", len(pdf), findChineseFontPath())

	htmlBody := RenderDailyReportHTML(data)
	if !strings.Contains(htmlBody, "每日运维与零信任安全巡检日报") || !strings.Contains(htmlBody, "腾讯云Git") {
		t.Fatalf("expected Chinese HTML daily report body")
	}
}
