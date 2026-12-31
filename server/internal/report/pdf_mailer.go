package report

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"html"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

type DailyNodeRow struct {
	Name         string
	PublicIP     string
	Provider     string
	Status       string
	CPUUsage     float64
	MemUsage     float64
	DiskUsage    float64
	AgentVersion string
}

type DailySummaryData struct {
	ReportDate     string
	GeneratedAt    string
	SiteName       string
	ConsoleURL     string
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
	Nodes          []DailyNodeRow
}

type SMTPSettings struct {
	Host       string
	Port       int
	User       string
	Pass       string
	UseTLS     bool
	Recipients []string
}

// RenderDailyReportHTML builds a polished, executive-grade HTML email compatible with
// Aliyun Exmail, QQ Mail, Apple Mail, Gmail, and Outlook.
func RenderDailyReportHTML(data DailySummaryData) string {
	siteName := strings.TrimSpace(data.SiteName)
	if siteName == "" {
		siteName = "AegisOps 海滩云卫"
	}
	consoleURL := strings.TrimRight(strings.TrimSpace(data.ConsoleURL), "/")

	healthLabel := "全集群运行平稳"
	healthBg := "#059669"
	if data.FiringAlerts > 0 {
		healthLabel = fmt.Sprintf("存在 %d 条待处理告警", data.FiringAlerts)
		healthBg = "#e11d48"
	} else if data.ExpiringTLS > 0 || (data.TotalBackups > 0 && data.HealthyBackups < data.TotalBackups) || (data.TotalNodes > 0 && data.OnlineNodes < data.TotalNodes) {
		healthLabel = "部分项目需关注"
		healthBg = "#d97706"
	}

	var nodeRowsHTML strings.Builder
	if len(data.Nodes) == 0 {
		nodeRowsHTML.WriteString(`<tr><td colspan="6" style="padding:18px 14px;text-align:center;color:#64748b;font-size:13px;">暂未纳管服务器节点</td></tr>`)
	} else {
		for idx, n := range data.Nodes {
			rowBg := "#ffffff"
			if idx%2 == 1 {
				rowBg = "#f8fafc"
			}
			stLabel, stBg, stFg := "离线", "#f1f5f9", "#64748b"
			if n.Status == "online" {
				stLabel, stBg, stFg = "在线", "#dcfce7", "#15803d"
			} else if n.Status == "warning" {
				stLabel, stBg, stFg = "预警", "#fef3c7", "#b45309"
			}
			ver := strings.TrimSpace(n.AgentVersion)
			if ver == "" {
				ver = "-"
			}
			nodeRowsHTML.WriteString(fmt.Sprintf(`
<tr style="background:%s;border-top:1px solid #e2e8f0;">
  <td style="padding:11px 12px;font-size:13px;font-weight:600;color:#0f172a;">%s<div style="font-size:11px;font-weight:400;color:#64748b;margin-top:2px;">%s</div></td>
  <td style="padding:11px 10px;font-family:Menlo,Consolas,monospace;font-size:12px;color:#334155;">%s</td>
  <td style="padding:11px 10px;"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;background:%s;color:%s;">%s</span></td>
  <td style="padding:11px 10px;font-family:Menlo,Consolas,monospace;font-size:12px;color:%s;font-weight:600;">%.1f%%</td>
  <td style="padding:11px 10px;font-family:Menlo,Consolas,monospace;font-size:12px;color:%s;font-weight:600;">%.1f%%</td>
  <td style="padding:11px 10px;font-family:Menlo,Consolas,monospace;font-size:12px;color:#475569;">%.1f%% / %s</td>
</tr>`,
				rowBg,
				html.EscapeString(n.Name),
				html.EscapeString(n.Provider),
				html.EscapeString(n.PublicIP),
				stBg, stFg, stLabel,
				metricHexColor(n.CPUUsage), n.CPUUsage,
				metricHexColor(n.MemUsage), n.MemUsage,
				n.DiskUsage, html.EscapeString(ver),
			))
		}
	}

	var findingsHTML strings.Builder
	if len(data.Highlights) == 0 && data.FiringAlerts == 0 && data.ExpiringTLS == 0 && (data.TotalBackups == 0 || data.HealthyBackups == data.TotalBackups) {
		findingsHTML.WriteString(`<div style="padding:12px 14px;border-radius:10px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-size:13px;line-height:1.6;">&#10003; 今日全集群节点、零信任放行规则、对象存储只写备份与域名 SSL 证书均处于健康状态，无需人工介入。</div>`)
	} else {
		findingsHTML.WriteString(`<ul style="margin:0;padding:0 0 0 18px;color:#334155;font-size:13px;line-height:1.8;">`)
		for _, h := range data.Highlights {
			findingsHTML.WriteString(fmt.Sprintf(`<li style="margin-bottom:4px;">%s</li>`, html.EscapeString(h)))
		}
		if len(data.Highlights) == 0 {
			if data.FiringAlerts > 0 {
				findingsHTML.WriteString(fmt.Sprintf(`<li>当前有 <strong>%d</strong> 条待处理安全或资源告警，请登录控制台核查。</li>`, data.FiringAlerts))
			}
			if data.ExpiringTLS > 0 {
				findingsHTML.WriteString(fmt.Sprintf(`<li>有 <strong>%d</strong> 个托管域名 SSL 证书即将到期或已过期，建议尽快续签。</li>`, data.ExpiringTLS))
			}
			if data.TotalNodes > data.OnlineNodes {
				findingsHTML.WriteString(fmt.Sprintf(`<li>有 <strong>%d</strong> 台已登记节点当前处于离线状态，请检查网络或 Agent 运行状态。</li>`, data.TotalNodes-data.OnlineNodes))
			}
		}
		findingsHTML.WriteString(`</ul>`)
	}

	ctaHTML := ""
	if consoleURL != "" {
		ctaHTML = fmt.Sprintf(`
<div style="margin-top:24px;text-align:center;">
  <a href="%s" target="_blank" style="display:inline-block;padding:11px 28px;border-radius:10px;background:linear-gradient(90deg,#0284c7,#4f46e5);color:#ffffff;font-size:13px;font-weight:600;text-decoration:none;letter-spacing:0.3px;">打开监控大盘查看详情 &rarr;</a>
</div>`, html.EscapeString(consoleURL))
	}

	alertColor := "#059669"
	if data.FiringAlerts > 0 {
		alertColor = "#e11d48"
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px 12px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;color:#0f172a;">
  <div style="max-width:680px;margin:0 auto;background:#ffffff;border-radius:16px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 8px 30px rgba(15,23,42,0.06);">
    <!-- Header Banner -->
    <div style="background:linear-gradient(135deg,#091428 0%%,#132a4f 58%%,#1d4ed8 100%%);padding:26px 28px;color:#ffffff;">
      <table width="100%%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          <td style="vertical-align:middle;">
            <div style="font-size:11px;font-weight:700;letter-spacing:1.6px;color:#38bdf8;text-transform:uppercase;">%s</div>
            <div style="font-size:21px;font-weight:700;margin-top:6px;letter-spacing:0.2px;">每日运维与零信任安全巡检日报</div>
            <div style="font-size:12px;color:#cbd5e1;margin-top:6px;">巡检日期：%s &nbsp;&middot;&nbsp; 生成时间：%s</div>
          </td>
          <td align="right" style="vertical-align:top;">
            <span style="display:inline-block;padding:6px 12px;border-radius:999px;background:%s;color:#ffffff;font-size:12px;font-weight:600;white-space:nowrap;">%s</span>
          </td>
        </tr>
      </table>
    </div>

    <!-- Body -->
    <div style="padding:24px 28px 28px;">
      <!-- Executive KPI Cards -->
      <table width="100%%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:separate;border-spacing:8px 0;margin:0 -8px;">
        <tr>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">在线主机</div>
            <div style="font-size:22px;font-weight:700;color:#0f172a;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d<span style="font-size:13px;color:#94a3b8;font-weight:500;"> / %d</span></div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">CPU %.1f%% &middot; 内存 %.1f%%</div>
          </td>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">待处理告警</div>
            <div style="font-size:22px;font-weight:700;color:%s;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d</div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">实时安全与资源巡检</div>
          </td>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">有效放行 IP</div>
            <div style="font-size:22px;font-weight:700;color:#0284c7;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d</div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">零信任动态门禁生效</div>
          </td>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">备份 / 域名证书</div>
            <div style="font-size:22px;font-weight:700;color:#0f172a;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d/%d</div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">%d 域名 &middot; %d 证书预警</div>
          </td>
        </tr>
      </table>

      <!-- Node Status Table -->
      <div style="margin-top:24px;">
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:10px;padding-left:10px;border-left:3px solid #0284c7;">服务器节点健康明细</div>
        <div style="border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
          <table width="100%%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
            <thead>
              <tr style="background:#f1f5f9;text-align:left;font-size:11px;color:#475569;">
                <th style="padding:10px 12px;font-weight:600;">节点别名</th>
                <th style="padding:10px 10px;font-weight:600;">公网 IP</th>
                <th style="padding:10px 10px;font-weight:600;">状态</th>
                <th style="padding:10px 10px;font-weight:600;">CPU</th>
                <th style="padding:10px 10px;font-weight:600;">内存</th>
                <th style="padding:10px 10px;font-weight:600;">磁盘 / 版本</th>
              </tr>
            </thead>
            <tbody>%s</tbody>
          </table>
        </div>
      </div>

      <!-- Key Findings -->
      <div style="margin-top:24px;">
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:10px;padding-left:10px;border-left:3px solid #4f46e5;">巡检结论与建议</div>
        %s
      </div>

      %s
    </div>

    <!-- Footer -->
    <div style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:14px 28px;font-size:11px;color:#64748b;text-align:center;line-height:1.6;">
      本邮件由 <strong>%s</strong> 自动生成并附带完整 PDF 归档报告（只读审计摘要）。<br/>
      如非本人配置，请及时检查监控中心邮箱投递设置。
    </div>
  </div>
</body>
</html>`,
		html.EscapeString(siteName),
		html.EscapeString(data.ReportDate),
		html.EscapeString(data.GeneratedAt),
		healthBg, html.EscapeString(healthLabel),
		data.OnlineNodes, data.TotalNodes, data.AvgCPU, data.AvgMem,
		alertColor, data.FiringAlerts,
		data.ActiveGrants,
		data.HealthyBackups, data.TotalBackups, data.TotalDomains, data.ExpiringTLS,
		nodeRowsHTML.String(),
		findingsHTML.String(),
		ctaHTML,
		html.EscapeString(siteName),
	)
}

// RenderTestEmailHTML builds a branded HTML verification card for SMTP connectivity tests.
func RenderTestEmailHTML(siteName, consoleURL string) string {
	if strings.TrimSpace(siteName) == "" {
		siteName = "AegisOps 海滩云卫"
	}
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:24px 12px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 6px 24px rgba(15,23,42,0.06);">
    <div style="background:linear-gradient(135deg,#091428,#1d4ed8);padding:20px 24px;color:#ffffff;">
      <div style="font-size:11px;font-weight:700;letter-spacing:1.5px;color:#38bdf8;">%s</div>
      <div style="font-size:18px;font-weight:700;margin-top:4px;">SMTP 邮件通道连通性验证成功</div>
    </div>
    <div style="padding:22px 24px;font-size:13px;color:#334155;line-height:1.7;">
      <div style="padding:12px 14px;border-radius:10px;background:#ecfdf5;border:1px solid #a7f3d0;color:#065f46;font-weight:600;">&#10003; 您的邮箱发信通道工作正常！</div>
      <p style="margin:14px 0 6px;">后续每日定时运维巡检日报、登录安全验证码以及关键告警通知均可通过此通道稳定送达。</p>
      <p style="margin:0;font-size:12px;color:#64748b;">测试时间：%s &nbsp;&middot;&nbsp; 控制台：%s</p>
    </div>
  </div>
</body>
</html>`, html.EscapeString(siteName), nowStr, html.EscapeString(consoleURL))
}

func metricHexColor(v float64) string {
	if v >= 80 {
		return "#e11d48"
	}
	if v >= 65 {
		return "#d97706"
	}
	return "#0284c7"
}

// GenerateDailyPDF produces a professionally styled, self-contained PDF 1.4 executive report
// using pure Go stdlib (with vector header banner, KPI cards, node table, and clean typography).
func GenerateDailyPDF(data DailySummaryData) []byte {
	var stream bytes.Buffer

	// 1. Deep Navy Header Banner (0, 742, 595, 100)
	stream.WriteString("0.05 0.11 0.22 rg\n0 742 595 100 re f\n")
	// Cyan Accent Strip at bottom of header
	stream.WriteString("0.01 0.52 0.78 rg\n0 739 595 3 re f\n")

	// Header Text
	stream.WriteString("BT\n")
	stream.WriteString("0.22 0.74 0.97 rg\n/F2 10 Tf\n42 814 Td\n(AEGISOPS  |  ZERO-TRUST INFRASTRUCTURE & SECURITY CENTER) Tj\n")
	stream.WriteString("1 1 1 rg\n/F2 18 Tf\n0 -26 Td\n(Daily Operations & Security Audit Report) Tj\n")
	stream.WriteString("0.78 0.84 0.91 rg\n/F1 9.5 Tf\n0 -20 Td\n")
	stream.WriteString(fmt.Sprintf("(Report Date: %s    |    Generated: %s) Tj\n",
		escapePDFString(sanitizePDFText(data.ReportDate)),
		escapePDFString(sanitizePDFText(data.GeneratedAt))))
	stream.WriteString("ET\n")

	// Health Pill on Top-Right
	pillR, pillG, pillB := 0.02, 0.59, 0.41
	pillText := "STATUS: HEALTHY"
	if data.FiringAlerts > 0 {
		pillR, pillG, pillB = 0.88, 0.11, 0.28
		pillText = fmt.Sprintf("ALERTS: %d FIRING", data.FiringAlerts)
	} else if data.ExpiringTLS > 0 || (data.TotalNodes > 0 && data.OnlineNodes < data.TotalNodes) {
		pillR, pillG, pillB = 0.85, 0.47, 0.02
		pillText = "STATUS: ATTENTION"
	}
	stream.WriteString(fmt.Sprintf("%.2f %.2f %.2f rg\n442 794 114 22 re f\n", pillR, pillG, pillB))
	stream.WriteString("BT\n1 1 1 rg\n/F2 9 Tf\n454 802 Td\n")
	stream.WriteString(fmt.Sprintf("(%s) Tj\nET\n", escapePDFString(pillText)))

	// 2. Executive KPI Cards (4 boxes across y=652..718)
	type kpiBox struct {
		label string
		value string
		sub   string
	}
	kpis := []kpiBox{
		{"ONLINE NODES", fmt.Sprintf("%d / %d", data.OnlineNodes, data.TotalNodes), fmt.Sprintf("CPU %.1f%%  MEM %.1f%%", data.AvgCPU, data.AvgMem)},
		{"FIRING ALERTS", fmt.Sprintf("%d", data.FiringAlerts), "Real-time Security"},
		{"ACTIVE ALLOWLIST", fmt.Sprintf("%d IPs", data.ActiveGrants), "Zero-Trust Gate"},
		{"BACKUPS / DOMAINS", fmt.Sprintf("%d / %d", data.HealthyBackups, data.TotalBackups), fmt.Sprintf("%d Domains (%d Exp)", data.TotalDomains, data.ExpiringTLS)},
	}
	for i, k := range kpis {
		x := 42 + i*130
		stream.WriteString("0.97 0.98 0.99 rg\n0.85 0.89 0.93 RG\n0.8 w\n")
		stream.WriteString(fmt.Sprintf("%d 652 122 66 re B\n", x))
		stream.WriteString("BT\n")
		stream.WriteString("0.40 0.46 0.55 rg\n/F2 7.5 Tf\n")
		stream.WriteString(fmt.Sprintf("%d 702 Td (%s) Tj\n", x+10, escapePDFString(k.label)))
		stream.WriteString("0.06 0.09 0.16 rg\n/F2 15 Tf\n")
		stream.WriteString(fmt.Sprintf("0 -22 Td (%s) Tj\n", escapePDFString(k.value)))
		stream.WriteString("0.40 0.46 0.55 rg\n/F1 7.5 Tf\n")
		stream.WriteString(fmt.Sprintf("0 -16 Td (%s) Tj\n", escapePDFString(k.sub)))
		stream.WriteString("ET\n")
	}

	// 3. Node Inventory Table
	y := 622
	stream.WriteString("0.01 0.52 0.78 rg\n42 620 3 13 re f\n")
	stream.WriteString("BT\n0.06 0.09 0.16 rg\n/F2 11 Tf\n52 622 Td\n(Managed Server Nodes Summary) Tj\nET\n")

	// Table Header Bar
	y -= 24
	stream.WriteString(fmt.Sprintf("0.94 0.96 0.98 rg\n42 %d 512 20 re f\n", y))
	stream.WriteString("BT\n0.28 0.34 0.42 rg\n/F2 8.5 Tf\n")
	stream.WriteString(fmt.Sprintf("50 %d Td (Public IP) Tj\n", y+7))
	stream.WriteString("115 0 Td (Status) Tj\n")
	stream.WriteString("70 0 Td (CPU) Tj\n")
	stream.WriteString("65 0 Td (Memory) Tj\n")
	stream.WriteString("70 0 Td (Disk) Tj\n")
	stream.WriteString("70 0 Td (Agent Version) Tj\nET\n")

	if len(data.Nodes) == 0 {
		y -= 22
		stream.WriteString(fmt.Sprintf("BT\n0.45 0.50 0.58 rg\n/F1 9 Tf\n50 %d Td (No server nodes enrolled yet.) Tj\nET\n", y+7))
	} else {
		maxRows := len(data.Nodes)
		if maxRows > 10 {
			maxRows = 10
		}
		for i := 0; i < maxRows; i++ {
			n := data.Nodes[i]
			y -= 20
			if i%2 == 1 {
				stream.WriteString(fmt.Sprintf("0.98 0.99 1.00 rg\n42 %d 512 20 re f\n", y))
			}
			stream.WriteString(fmt.Sprintf("0.88 0.91 0.94 RG\n0.5 w\n42 %d m 554 %d l S\n", y, y))
			st := strings.ToUpper(sanitizePDFText(n.Status))
			if st == "" {
				st = "OFFLINE"
			}
			ver := sanitizePDFText(n.AgentVersion)
			if ver == "" {
				ver = "-"
			}
			stream.WriteString("BT\n0.12 0.16 0.24 rg\n/F1 8.5 Tf\n")
			stream.WriteString(fmt.Sprintf("50 %d Td (%s) Tj\n", y+6, escapePDFString(sanitizePDFText(n.PublicIP))))
			stream.WriteString(fmt.Sprintf("115 0 Td (%s) Tj\n", escapePDFString(st)))
			stream.WriteString(fmt.Sprintf("70 0 Td (%.1f%%) Tj\n", n.CPUUsage))
			stream.WriteString(fmt.Sprintf("65 0 Td (%.1f%%) Tj\n", n.MemUsage))
			stream.WriteString(fmt.Sprintf("70 0 Td (%.1f%%) Tj\n", n.DiskUsage))
			stream.WriteString(fmt.Sprintf("70 0 Td (%s) Tj\nET\n", escapePDFString(ver)))
		}
	}

	// 4. Key Findings Section
	y -= 34
	if y < 130 {
		y = 130
	}
	stream.WriteString(fmt.Sprintf("0.31 0.27 0.90 rg\n42 %d 3 13 re f\n", y-2))
	stream.WriteString(fmt.Sprintf("BT\n0.06 0.09 0.16 rg\n/F2 11 Tf\n52 %d Td\n(Key Findings & Action Items) Tj\nET\n", y))

	findings := make([]string, 0, 5)
	for _, h := range data.Highlights {
		if clean := sanitizePDFText(h); clean != "" {
			findings = append(findings, clean)
		}
	}
	if len(findings) == 0 {
		if data.FiringAlerts == 0 && data.ExpiringTLS == 0 && (data.TotalBackups == 0 || data.HealthyBackups == data.TotalBackups) {
			findings = append(findings, "All monitored servers, zero-trust allowlists, backups, and TLS certificates are healthy.")
		} else {
			if data.FiringAlerts > 0 {
				findings = append(findings, fmt.Sprintf("%d firing alerts require operator review in the AegisOps dashboard.", data.FiringAlerts))
			}
			if data.ExpiringTLS > 0 {
				findings = append(findings, fmt.Sprintf("%d managed domains have expiring or expired SSL/TLS certificates.", data.ExpiringTLS))
			}
			if data.TotalNodes > data.OnlineNodes {
				findings = append(findings, fmt.Sprintf("%d enrolled nodes are currently offline.", data.TotalNodes-data.OnlineNodes))
			}
		}
	}
	y -= 20
	for _, f := range findings {
		if y < 70 {
			break
		}
		stream.WriteString(fmt.Sprintf("BT\n0.20 0.25 0.33 rg\n/F1 9.5 Tf\n52 %d Td (- %s) Tj\nET\n", y, escapePDFString(f)))
		y -= 16
	}

	// 5. Footer
	stream.WriteString("0.85 0.89 0.93 RG\n0.6 w\n42 52 m 554 52 l S\n")
	stream.WriteString("BT\n0.48 0.54 0.62 rg\n/F1 8 Tf\n42 36 Td\n(Generated automatically by AegisOps Center  |  Read-Only Daily Operations & Security Audit Archive) Tj\nET\n")

	streamBytes := stream.Bytes()

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	offsets := make([]int, 7)

	writeObj := func(id int, body string) {
		offsets[id] = pdf.Len()
		pdf.WriteString(fmt.Sprintf("%d 0 obj\n%s\nendobj\n", id, body))
	}

	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	writeObj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>")
	writeObj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeObj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	writeObj(6, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(streamBytes), string(streamBytes)))

	xrefPos := pdf.Len()
	pdf.WriteString("xref\n0 7\n0000000000 65535 f \n")
	for i := 1; i <= 6; i++ {
		pdf.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	pdf.WriteString(fmt.Sprintf("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xrefPos))
	return pdf.Bytes()
}

// SendPDFEmail delivers a multipart/mixed MIME email (auto-detecting HTML vs plain-text body)
// with an optional PDF report attachment. Supports both implicit TLS (465) and STARTTLS (587).
func SendPDFEmail(cfg SMTPSettings, subject, body, filename string, pdfData []byte) error {
	if cfg.Host == "" || cfg.User == "" || len(cfg.Recipients) == 0 {
		return fmt.Errorf("SMTP 配置或收件人邮箱不完整")
	}
	port := cfg.Port
	if port <= 0 {
		port = 465
	}

	isHTML := strings.HasPrefix(strings.TrimSpace(body), "<")
	contentType := "text/plain; charset=UTF-8"
	if isHTML {
		contentType = "text/html; charset=UTF-8"
	}

	boundary := fmt.Sprintf("AEGIS_OPS_%d", time.Now().UnixNano())
	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: %s\r\n", cfg.User))
	msg.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(cfg.Recipients, ", ")))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", mime.BEncoding.Encode("UTF-8", subject)))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%s\r\n\r\n", boundary))

	// Body part (HTML or plain text, base64 encoded for 100% safe UTF-8 delivery across all MTAs)
	msg.WriteString(fmt.Sprintf("--%s\r\n", boundary))
	msg.WriteString(fmt.Sprintf("Content-Type: %s\r\n", contentType))
	msg.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	bodyB64 := base64.StdEncoding.EncodeToString([]byte(body))
	for i := 0; i < len(bodyB64); i += 76 {
		end := i + 76
		if end > len(bodyB64) {
			end = len(bodyB64)
		}
		msg.WriteString(bodyB64[i:end] + "\r\n")
	}
	msg.WriteString("\r\n")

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
	user := strings.TrimSpace(cfg.User)
	pass := strings.TrimSpace(cfg.Pass)
	plainAuth := smtp.PlainAuth("", user, pass, cfg.Host)
	lAuth := &loginAuth{username: user, password: pass}

	authWithFallback := func(client *smtp.Client) error {
		if err := client.Auth(plainAuth); err != nil {
			if err2 := client.Auth(lAuth); err2 != nil {
				msg := err.Error()
				if strings.Contains(msg, "526") {
					return fmt.Errorf("SMTP 认证失败: %s（提示：阿里云企业邮箱 526 通常表示需使用「三方客户端安全密码/授权码」而非网页登录密码，或在邮箱安全设置中开启第三方客户端收发）", msg)
				}
				return fmt.Errorf("SMTP 认证失败: %w", err)
			}
		}
		return nil
	}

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
		if err := authWithFallback(client); err != nil {
			return err
		}
		if err := client.Mail(user); err != nil {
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

	// STARTTLS / Plaintext (e.g. port 587 or 25) with AUTH PLAIN -> AUTH LOGIN fallback
	conn, err := net.DialTimeout("tcp", addr, 12*time.Second)
	if err != nil {
		return fmt.Errorf("SMTP 连接失败: %w", err)
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("SMTP STARTTLS 升级失败: %w", err)
		}
	}
	if err := authWithFallback(client); err != nil {
		return err
	}
	if err := client.Mail(user); err != nil {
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

type loginAuth struct {
	username, password string
}

func (a *loginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(strings.TrimSpace(string(fromServer)))
	if strings.Contains(prompt, "username") || strings.Contains(prompt, "user") {
		return []byte(a.username), nil
	}
	if strings.Contains(prompt, "password") || strings.Contains(prompt, "pass") {
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected SMTP LOGIN challenge: %s", string(fromServer))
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
