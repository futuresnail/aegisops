package report

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html"
	"mime"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/signintech/gopdf"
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

type DailyAuthPersonRow struct {
	OwnerLabel    string   `json:"owner_label"`
	ActiveIPCount int      `json:"active_ip_count"`
	IPs           []string `json:"ips"`
	Services      string   `json:"services"`
	LatestExpires string   `json:"latest_expires"`
}

type DailyDeniedRegionRow struct {
	Region    string   `json:"region"`
	Count     int      `json:"count"`
	SampleIPs []string `json:"sample_ips"`
	LatestAt  string   `json:"latest_at"`
}

type DailySummaryData struct {
	ReportDate            string                 `json:"report_date"`
	WindowRange           string                 `json:"window_range"` // e.g. "2026-12-31 08:00 ~ 2027-01-01 08:00（近 24 小时）"
	GeneratedAt           string                 `json:"generated_at"`
	SiteName              string                 `json:"site_name"`
	ConsoleURL            string                 `json:"console_url"`
	TotalNodes            int                    `json:"total_nodes"`
	OnlineNodes           int                    `json:"online_nodes"`
	AvgCPU                float64                `json:"avg_cpu"`
	AvgMem                float64                `json:"avg_mem"`
	ActiveGrants          int                    `json:"active_grants"`
	AuthorizedPersonCount int                    `json:"authorized_person_count"`
	AuthorizedPeople      []DailyAuthPersonRow   `json:"authorized_people"`
	DeniedTodayTotal      int                    `json:"denied_today_total"`
	DeniedRegions         []DailyDeniedRegionRow `json:"denied_regions"`
	HealthyBackups        int                    `json:"healthy_backups"`
	TotalBackups          int                    `json:"total_backups"`
	TotalDomains          int                    `json:"total_domains"`
	ExpiringTLS           int                    `json:"expiring_tls"`
	FiringAlerts          int                    `json:"firing_alerts"`
	Highlights            []string               `json:"highlights"`
	Nodes                 []DailyNodeRow         `json:"nodes"`
}

type SMTPSettings struct {
	Host       string
	Port       int
	User       string
	Pass       string
	UseTLS     bool
	SenderName string
	Recipients []string
}

func renderEmailSignatureHTML(siteName, consoleURL string) string {
	sn := strings.TrimSpace(siteName)
	if sn == "" {
		sn = "AegisOps 海滩云卫"
	}
	consoleLine := ""
	if u := strings.TrimRight(strings.TrimSpace(consoleURL), "/"); u != "" {
		consoleLine = fmt.Sprintf(` &nbsp;|&nbsp; 控制台：<a href="%s" style="color:#0284c7;text-decoration:none;">%s</a>`, html.EscapeString(u), html.EscapeString(u))
	}
	return fmt.Sprintf(`
    <div style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:18px 28px;font-size:12px;color:#475569;line-height:1.7;">
      <table width="100%%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          <td style="vertical-align:top;">
            <div style="font-weight:700;color:#0f172a;font-size:13px;">%s · 安全运维监控中心</div>
            <div style="font-size:11px;color:#64748b;margin-top:2px;">多云零信任动态门禁与自动化巡检平台%s</div>
            <div style="font-size:11px;color:#94a3b8;margin-top:6px;">此邮件由系统自动签发，请勿直接回复。如非本人或团队授权操作，请立即登录控制台核查审计日志。</div>
          </td>
        </tr>
      </table>
    </div>`, html.EscapeString(sn), consoleLine)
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

	var authPeopleHTML strings.Builder
	if len(data.AuthorizedPeople) == 0 {
		authPeopleHTML.WriteString(`<tr><td colspan="4" style="padding:14px 12px;text-align:center;color:#64748b;font-size:12px;">当前暂无实时生效的授权放行记录</td></tr>`)
	} else {
		for idx, p := range data.AuthorizedPeople {
			rowBg := "#ffffff"
			if idx%2 == 1 {
				rowBg = "#f8fafc"
			}
			ipsStr := strings.Join(p.IPs, "、")
			if ipsStr == "" {
				ipsStr = "-"
			}
			svcStr := strings.TrimSpace(p.Services)
			if svcStr == "" {
				svcStr = "全端口/门禁"
			}
			authPeopleHTML.WriteString(fmt.Sprintf(`
<tr style="background:%s;border-top:1px solid #e2e8f0;">
  <td style="padding:10px 12px;font-size:12px;font-weight:600;color:#0f172a;">%s</td>
  <td style="padding:10px 10px;"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:#e0f2fe;color:#0369a1;font-family:Menlo,Consolas,monospace;">%d 个 IP</span></td>
  <td style="padding:10px 10px;font-family:Menlo,Consolas,monospace;font-size:11px;color:#334155;word-break:break-all;">%s</td>
  <td style="padding:10px 10px;font-size:11px;color:#475569;">%s</td>
</tr>`, rowBg, html.EscapeString(p.OwnerLabel), p.ActiveIPCount, html.EscapeString(ipsStr), html.EscapeString(svcStr)))
		}
	}

	var deniedRegionsHTML strings.Builder
	if len(data.DeniedRegions) == 0 {
		deniedRegionsHTML.WriteString(`<div style="padding:12px 14px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0;color:#64748b;font-size:12px;">今日暂未记录到外部未授权拦截事件。</div>`)
	} else {
		deniedRegionsHTML.WriteString(`<div style="border:1px solid #fecdd3;border-radius:12px;overflow:hidden;"><table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:#fff1f2;text-align:left;font-size:11px;color:#9f1239;"><th style="padding:9px 12px;font-weight:600;">来源地区</th><th style="padding:9px 10px;font-weight:600;">今日拦截次数</th><th style="padding:9px 10px;font-weight:600;">代表拦截 IP</th><th style="padding:9px 10px;font-weight:600;">最近拦截时间</th></tr></thead><tbody>`)
		for idx, dr := range data.DeniedRegions {
			rowBg := "#ffffff"
			if idx%2 == 1 {
				rowBg = "#fff5f7"
			}
			sampleStr := strings.Join(dr.SampleIPs, "、")
			if sampleStr == "" {
				sampleStr = "-"
			}
			deniedRegionsHTML.WriteString(fmt.Sprintf(`
<tr style="background:%s;border-top:1px solid #ffe4e6;">
  <td style="padding:9px 12px;font-size:12px;font-weight:600;color:#881337;">%s</td>
  <td style="padding:9px 10px;"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:#ffe4e6;color:#be123c;font-family:Menlo,Consolas,monospace;">%d 次</span></td>
  <td style="padding:9px 10px;font-family:Menlo,Consolas,monospace;font-size:11px;color:#475569;word-break:break-all;">%s</td>
  <td style="padding:9px 10px;font-family:Menlo,Consolas,monospace;font-size:11px;color:#64748b;">%s</td>
</tr>`, rowBg, html.EscapeString(dr.Region), dr.Count, html.EscapeString(sampleStr), html.EscapeString(dr.LatestAt)))
		}
		deniedRegionsHTML.WriteString(`</tbody></table></div>`)
	}

	windowLabel := strings.TrimSpace(data.WindowRange)
	if windowLabel == "" {
		windowLabel = data.ReportDate + "（近 24 小时）"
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
            <div style="font-size:12px;color:#cbd5e1;margin-top:6px;">统计周期：%s &nbsp;&middot;&nbsp; 生成时间：%s</div>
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
            <div style="font-size:11px;color:#64748b;">实时授权人数 / 凭据</div>
            <div style="font-size:22px;font-weight:700;color:#0284c7;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d<span style="font-size:13px;color:#64748b;font-weight:500;">人 / %d IP</span></div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">零信任动态门禁生效</div>
          </td>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">近 24 小时拦截</div>
            <div style="font-size:22px;font-weight:700;color:#e11d48;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d<span style="font-size:13px;color:#94a3b8;font-weight:500;"> 次</span></div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">覆盖 %d 个来源地区</div>
          </td>
          <td width="25%%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:12px;padding:14px 12px;">
            <div style="font-size:11px;color:#64748b;">告警 / 备份 / 证书</div>
            <div style="font-size:22px;font-weight:700;color:%s;margin-top:6px;font-family:Menlo,Consolas,monospace;">%d<span style="font-size:13px;color:#94a3b8;font-weight:500;"> 告警</span></div>
            <div style="font-size:11px;color:#64748b;margin-top:4px;">备份 %d/%d &middot; %d 证书预警</div>
          </td>
        </tr>
      </table>

      <!-- Authorized People & IP Grants -->
      <div style="margin-top:24px;">
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:10px;padding-left:10px;border-left:3px solid #0ea5e9;">实时授权人员与 IP 凭据明细（共 %d 人 / %d 条生效放行）</div>
        <div style="border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
          <table width="100%%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
            <thead>
              <tr style="background:#f1f5f9;text-align:left;font-size:11px;color:#475569;">
                <th style="padding:9px 12px;font-weight:600;">授权人员 / 标识</th>
                <th style="padding:9px 10px;font-weight:600;">当前 IP 凭据数</th>
                <th style="padding:9px 10px;font-weight:600;">放行公网 IP 列表</th>
                <th style="padding:9px 10px;font-weight:600;">放行范围</th>
              </tr>
            </thead>
            <tbody>%s</tbody>
          </table>
        </div>
      </div>

      <!-- Last 24h Denied / Blocked Regional Summary -->
      <div style="margin-top:24px;">
        <div style="font-size:14px;font-weight:700;color:#0f172a;margin-bottom:10px;padding-left:10px;border-left:3px solid #e11d48;">近 24 小时拒绝访问与地域拦截记录（共拦截 %d 次）</div>
        %s
      </div>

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

    <!-- Branded Email Signature -->
    %s
  </div>
</body>
</html>`,
		html.EscapeString(siteName),
		html.EscapeString(windowLabel),
		html.EscapeString(data.GeneratedAt),
		healthBg, html.EscapeString(healthLabel),
		data.OnlineNodes, data.TotalNodes, data.AvgCPU, data.AvgMem,
		data.AuthorizedPersonCount, data.ActiveGrants,
		data.DeniedTodayTotal, len(data.DeniedRegions),
		alertColor, data.FiringAlerts, data.HealthyBackups, data.TotalBackups, data.ExpiringTLS,
		data.AuthorizedPersonCount, data.ActiveGrants, authPeopleHTML.String(),
		data.DeniedTodayTotal, deniedRegionsHTML.String(),
		nodeRowsHTML.String(),
		findingsHTML.String(),
		ctaHTML,
		renderEmailSignatureHTML(siteName, consoleURL),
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
      <p style="margin:14px 0 6px;">后续每日定时运维巡检日报、登录安全验证码、访问授权邀请以及关键告警通知均可通过此通道稳定送达。</p>
      <p style="margin:0;font-size:12px;color:#64748b;">测试时间：%s &nbsp;&middot;&nbsp; 控制台：%s</p>
    </div>
    %s
  </div>
</body>
</html>`, html.EscapeString(siteName), nowStr, html.EscapeString(consoleURL), renderEmailSignatureHTML(siteName, consoleURL))
}

// RenderOTPEmailHTML builds a formal branded HTML verification code email with signature.
func RenderOTPEmailHTML(siteName, code, purpose, consoleURL string) string {
	sn := strings.TrimSpace(siteName)
	if sn == "" {
		sn = "AegisOps 海滩云卫"
	}
	if strings.TrimSpace(purpose) == "" {
		purpose = "安全登录身份验证"
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px 12px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 6px 24px rgba(15,23,42,0.06);">
    <div style="background:linear-gradient(135deg,#091428,#1d4ed8);padding:20px 24px;color:#ffffff;">
      <div style="font-size:11px;font-weight:700;letter-spacing:1.5px;color:#38bdf8;">%s</div>
      <div style="font-size:18px;font-weight:700;margin-top:4px;">%s验证码</div>
    </div>
    <div style="padding:22px 24px;font-size:13px;color:#334155;line-height:1.7;">
      <p style="margin:0 0 14px;">您正在进行 <strong>%s</strong> 操作，本次 6 位一次性安全验证码如下（5 分钟内有效）：</p>
      <div style="background:#f0f9ff;border:1px dashed #38bdf8;border-radius:12px;padding:16px;text-align:center;margin-bottom:16px;">
        <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0f172a;font-family:Menlo,Consolas,monospace;">%s</div>
      </div>
      <p style="margin:0;font-size:12px;color:#64748b;">如非本人操作，请勿将验证码泄露给任何人，并及时检查账号安全。</p>
    </div>
    %s
  </div>
</body>
</html>`, html.EscapeString(sn), html.EscapeString(purpose), html.EscapeString(purpose), html.EscapeString(code), renderEmailSignatureHTML(sn, consoleURL))
}

// InviteEmailData holds structured fields for a formal zero-trust access invitation email.
type InviteEmailData struct {
	SiteName      string
	ConsoleURL    string
	InviteType    string // "one_time" | "long_term"
	InviteeName   string
	CreatedBy     string
	NodeScopeText string
	ServicesText  string
	DurationText  string
	ExpiresAtText string
	InviteURL     string
	Passcode      string
}

// RenderInviteEmailHTML builds a formal, branded Chinese HTML access-invitation email.
func RenderInviteEmailHTML(d InviteEmailData) string {
	siteName := strings.TrimSpace(d.SiteName)
	if siteName == "" {
		siteName = "AegisOps 海滩云卫"
	}
	isLongTerm := d.InviteType == "long_term"
	title := "一次性零信任访问授权邀请"
	subLine := fmt.Sprintf("由管理员 %s 签发 &nbsp;&middot;&nbsp; 仅限本人单次核销", html.EscapeString(d.CreatedBy))
	intro := "管理员已为您开通临时零信任门禁自助放行权限。请使用需要访问内部服务的电脑打开下方链接，并输入 6 位核销口令完成本机公网 IP 自动放行。"
	codeLabel := "6 位核销口令（一次性有效）"
	ctaLabel := "前往核销并放行当前 IP &rarr;"
	if isLongTerm {
		title = "长期多 IP 个人零信任访问通道"
		subLine = fmt.Sprintf("由管理员 %s 签发 &nbsp;&middot;&nbsp; 绑定个人 2FA 后支持随时自助切换公网 IP", html.EscapeString(d.CreatedBy))
		intro = "管理员已为您开通<strong>长期多 IP 个人零信任通道</strong>。首次打开请使用下方 6 位初始激活码绑定您自己的手机身份验证器（2FA）；绑定完成后，今后更换网络或出差时随时输入 6 位 2FA 动态口令即可放行新 IP，并可自主选择是否撤销上一次旧 IP。"
		codeLabel = "6 位初始激活码（用于首次绑定您的 2FA）"
		ctaLabel = "打开专属通道并绑定 2FA &rarr;"
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px 12px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;color:#0f172a;">
  <div style="max-width:600px;margin:0 auto;background:#ffffff;border-radius:16px;overflow:hidden;border:1px solid #e2e8f0;box-shadow:0 8px 30px rgba(15,23,42,0.06);">
    <div style="background:linear-gradient(135deg,#091428 0%%,#132a4f 58%%,#1d4ed8 100%%);padding:24px 28px;color:#ffffff;">
      <div style="font-size:11px;font-weight:700;letter-spacing:1.5px;color:#38bdf8;">%s</div>
      <div style="font-size:20px;font-weight:700;margin-top:6px;">%s</div>
      <div style="font-size:12px;color:#cbd5e1;margin-top:4px;">%s</div>
    </div>

    <div style="padding:24px 28px 28px;font-size:13px;color:#334155;line-height:1.7;">
      <p style="margin:0 0 14px;">您好 <strong>%s</strong>：</p>
      <p style="margin:0 0 18px;">%s</p>

      <div style="border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;margin-bottom:20px;">
        <table width="100%%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;font-size:13px;">
          <tr style="background:#f8fafc;border-bottom:1px solid #e2e8f0;">
            <td style="padding:10px 14px;color:#64748b;width:110px;">授权服务器</td>
            <td style="padding:10px 14px;font-weight:600;color:#0f172a;">%s</td>
          </tr>
          <tr style="background:#ffffff;border-bottom:1px solid #e2e8f0;">
            <td style="padding:10px 14px;color:#64748b;">允许访问服务</td>
            <td style="padding:10px 14px;font-weight:600;color:#0284c7;">%s</td>
          </tr>
          <tr style="background:#f8fafc;border-bottom:1px solid #e2e8f0;">
            <td style="padding:10px 14px;color:#64748b;">单次放行时长</td>
            <td style="padding:10px 14px;font-weight:600;color:#0f172a;">%s（到期自动回收）</td>
          </tr>
          <tr style="background:#ffffff;">
            <td style="padding:10px 14px;color:#64748b;">通道有效期至</td>
            <td style="padding:10px 14px;font-family:Menlo,Consolas,monospace;font-size:12px;color:#475569;">%s</td>
          </tr>
        </table>
      </div>

      <div style="background:#f0f9ff;border:1px dashed #38bdf8;border-radius:12px;padding:16px;text-align:center;margin-bottom:22px;">
        <div style="font-size:12px;color:#0369a1;margin-bottom:6px;">%s</div>
        <div style="font-size:28px;font-weight:800;letter-spacing:6px;color:#0f172a;font-family:Menlo,Consolas,monospace;">%s</div>
      </div>

      <div style="text-align:center;margin-bottom:18px;">
        <a href="%s" target="_blank" style="display:inline-block;padding:12px 30px;border-radius:10px;background:linear-gradient(90deg,#0284c7,#4f46e5);color:#ffffff;font-size:14px;font-weight:600;text-decoration:none;letter-spacing:0.3px;">%s</a>
      </div>

      <div style="font-size:11px;color:#64748b;word-break:break-all;background:#f8fafc;border-radius:8px;padding:10px 12px;">
        如按钮无法点击，请复制以下链接至浏览器打开：<br/>
        <a href="%s" style="color:#0284c7;text-decoration:none;">%s</a>
      </div>
    </div>

    %s
  </div>
</body>
</html>`,
		html.EscapeString(siteName),
		title,
		subLine,
		html.EscapeString(d.InviteeName),
		intro,
		html.EscapeString(d.NodeScopeText),
		html.EscapeString(d.ServicesText),
		html.EscapeString(d.DurationText),
		html.EscapeString(d.ExpiresAtText),
		codeLabel,
		html.EscapeString(d.Passcode),
		html.EscapeString(d.InviteURL),
		ctaLabel,
		html.EscapeString(d.InviteURL),
		html.EscapeString(d.InviteURL),
		renderEmailSignatureHTML(siteName, d.ConsoleURL),
	)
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

func chineseFontCandidates() []string {
	candidates := []string{
		strings.TrimSpace(os.Getenv("OPS_PDF_FONT_PATH")),
		"/usr/share/fonts/wenquanyi/wqy-zenhei.ttc",
		"/usr/share/fonts/wqy-zenhei/wqy-zenhei.ttc",
		"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
		"/usr/share/fonts/noto/NotoSansCJK-Regular.ttc",
		"/System/Library/Fonts/Supplemental/Songti.ttc",
		"/Library/Fonts/Arial Unicode.ttf",
		"/System/Library/Fonts/STHeiti Medium.ttc",
	}
	var out []string
	seen := make(map[string]bool)
	for _, p := range candidates {
		if p == "" || seen[p] {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			seen[p] = true
			out = append(out, p)
		}
	}
	_ = filepath.Walk("/usr/share/fonts", func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() || seen[path] {
			return nil
		}
		low := strings.ToLower(info.Name())
		if (strings.HasSuffix(low, ".ttc") || strings.HasSuffix(low, ".ttf")) &&
			(strings.Contains(low, "wqy") || strings.Contains(low, "cjk") || strings.Contains(low, "noto") || strings.Contains(low, "hei") || strings.Contains(low, "song")) {
			seen[path] = true
			out = append(out, path)
		}
		return nil
	})
	return out
}

func findChineseFontPath() string {
	list := chineseFontCandidates()
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// GenerateDailyPDF produces a professionally styled, 100% Chinese PDF 1.4 executive report
// with embedded subsetted TrueType CJK font (renders crisply in Chrome, Safari, Preview, Windows, Aliyun/QQ Mail).
func GenerateDailyPDF(data DailySummaryData) []byte {
	for _, fontPath := range chineseFontCandidates() {
		if b, err := generateChineseGoPDF(data, fontPath); err == nil && len(b) > 0 {
			return b
		}
	}
	return generateFallbackASCIIPDF(data)
}

// extractTTFBytes reads a .ttf file directly or unpacks font #0 from a TrueType Collection (.ttc)
// into a standalone in-memory .ttf buffer so gopdf can subset & embed Chinese glyphs cleanly.
func extractTTFBytes(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < 16 || string(raw[:4]) != "ttcf" {
		return raw, nil
	}
	numFonts := binary.BigEndian.Uint32(raw[8:12])
	if numFonts == 0 || len(raw) < 16 {
		return nil, fmt.Errorf("empty ttc font collection")
	}
	fontOff := int(binary.BigEndian.Uint32(raw[12:16]))
	if fontOff < 0 || fontOff+12 > len(raw) {
		return nil, fmt.Errorf("invalid ttc font offset")
	}
	numTables := int(binary.BigEndian.Uint16(raw[fontOff+4 : fontOff+6]))
	dirEnd := fontOff + 12 + numTables*16
	if numTables <= 0 || dirEnd > len(raw) {
		return nil, fmt.Errorf("invalid ttc table directory")
	}

	headerSize := 12 + numTables*16
	var out bytes.Buffer
	out.Write(raw[fontOff : fontOff+12])

	type tbl struct {
		rec    []byte
		srcOff int
		length int
	}
	tables := make([]tbl, 0, numTables)
	nextOff := headerSize
	for i := 0; i < numTables; i++ {
		recPos := fontOff + 12 + i*16
		srcOff := int(binary.BigEndian.Uint32(raw[recPos+8 : recPos+12]))
		length := int(binary.BigEndian.Uint32(raw[recPos+12 : recPos+16]))
		if srcOff < 0 || length < 0 || srcOff+length > len(raw) {
			return nil, fmt.Errorf("invalid ttc table bounds")
		}
		recCopy := make([]byte, 16)
		copy(recCopy, raw[recPos:recPos+16])
		binary.BigEndian.PutUint32(recCopy[8:12], uint32(nextOff))
		out.Write(recCopy)
		tables = append(tables, tbl{rec: recCopy, srcOff: srcOff, length: length})
		padded := (length + 3) &^ 3
		nextOff += padded
	}
	for _, t := range tables {
		out.Write(raw[t.srcOff : t.srcOff+t.length])
		if pad := (4 - (t.length % 4)) % 4; pad > 0 {
			out.Write(make([]byte, pad))
		}
	}
	return out.Bytes(), nil
}

func generateChineseGoPDF(data DailySummaryData, fontPath string) ([]byte, error) {
	siteName := strings.TrimSpace(data.SiteName)
	if siteName == "" {
		siteName = "海滩云卫 AegisOps"
	}

	ttfBytes, err := extractTTFBytes(fontPath)
	if err != nil {
		return nil, err
	}

	pdf := gopdf.GoPdf{}
	pdf.Start(gopdf.Config{PageSize: *gopdf.PageSizeA4}) // 595.28 x 841.89 pt
	pdf.AddPage()

	if err := pdf.AddTTFFontData("zh", ttfBytes); err != nil {
		return nil, err
	}

	drawText := func(x, y, size float64, r, g, b uint8, text string) {
		_ = pdf.SetFont("zh", "", size)
		pdf.SetTextColor(r, g, b)
		pdf.SetXY(x, y)
		_ = pdf.Text(text)
	}

	// 1. Deep Navy Header Banner (0, 0, 595.28, 102)
	pdf.SetFillColor(12, 27, 56)
	pdf.RectFromUpperLeftWithStyle(0, 0, 595.28, 102, "F")
	// Cyan Accent Bar
	pdf.SetFillColor(2, 132, 199)
	pdf.RectFromUpperLeftWithStyle(0, 102, 595.28, 3, "F")

	drawText(40, 28, 10, 56, 189, 248, siteName+"  |  多云零信任运维与安全监控中心")
	drawText(40, 56, 18, 255, 255, 255, "每日服务器运维与安全巡检日报")
	windowLabel := strings.TrimSpace(data.WindowRange)
	if windowLabel == "" {
		windowLabel = data.ReportDate + "（近 24 小时）"
	}
	drawText(40, 80, 9.5, 203, 213, 225, fmt.Sprintf("统计周期：%s    |    生成时间：%s", windowLabel, data.GeneratedAt))

	// Status Pill on Top-Right
	pillR, pillG, pillB := uint8(5), uint8(150), uint8(105)
	pillText := "状态：全集群健康"
	if data.FiringAlerts > 0 {
		pillR, pillG, pillB = 225, 29, 72
		pillText = fmt.Sprintf("待处理告警：%d 条", data.FiringAlerts)
	} else if data.ExpiringTLS > 0 || (data.TotalNodes > 0 && data.OnlineNodes < data.TotalNodes) {
		pillR, pillG, pillB = 217, 119, 6
		pillText = "状态：部分需关注"
	}
	pdf.SetFillColor(pillR, pillG, pillB)
	pdf.RectFromUpperLeftWithStyle(440, 32, 116, 24, "F")
	drawText(452, 47, 9.5, 255, 255, 255, pillText)

	// 2. Executive KPI Cards (4 boxes at y=126..194)
	type kpiBox struct {
		label string
		value string
		sub   string
		vr    uint8
		vg    uint8
		vb    uint8
	}
	alertR, alertG, alertB := uint8(5), uint8(150), uint8(105)
	if data.FiringAlerts > 0 {
		alertR, alertG, alertB = 225, 29, 72
	}
	kpis := []kpiBox{
		{"在线主机", fmt.Sprintf("%d / %d", data.OnlineNodes, data.TotalNodes), fmt.Sprintf("CPU %.1f%% · 内存 %.1f%%", data.AvgCPU, data.AvgMem), 15, 23, 42},
		{"实时授权人数 / 凭据", fmt.Sprintf("%d人 / %dIP", data.AuthorizedPersonCount, data.ActiveGrants), "零信任动态门禁生效", 2, 132, 199},
		{"近 24 小时拦截", fmt.Sprintf("%d 次", data.DeniedTodayTotal), fmt.Sprintf("覆盖 %d 个来源地区", len(data.DeniedRegions)), 225, 29, 72},
		{"告警 / 备份 / 证书", fmt.Sprintf("%d 告警", data.FiringAlerts), fmt.Sprintf("备份 %d/%d · %d 证书预警", data.HealthyBackups, data.TotalBackups, data.ExpiringTLS), alertR, alertG, alertB},
	}
	for i, k := range kpis {
		x := 40.0 + float64(i)*131.0
		pdf.SetFillColor(248, 250, 252)
		pdf.SetStrokeColor(220, 228, 238)
		pdf.SetLineWidth(0.7)
		pdf.RectFromUpperLeftWithStyle(x, 126, 123, 68, "FD")
		drawText(x+10, 143, 8.5, 100, 116, 139, k.label)
		drawText(x+10, 168, 15, k.vr, k.vg, k.vb, k.value)
		drawText(x+10, 185, 7.8, 100, 116, 139, k.sub)
	}

	// 3. Managed Server Nodes Table
	y := 222.0
	pdf.SetFillColor(2, 132, 199)
	pdf.RectFromUpperLeftWithStyle(40, y-11, 3, 13, "F")
	drawText(50, y, 11.5, 15, 23, 42, "服务器节点健康明细")

	y += 14
	pdf.SetFillColor(241, 245, 249)
	pdf.RectFromUpperLeftWithStyle(40, y, 516, 22, "F")
	drawText(48, y+14, 8.5, 71, 85, 105, "节点别名")
	drawText(158, y+14, 8.5, 71, 85, 105, "公网 IP")
	drawText(262, y+14, 8.5, 71, 85, 105, "状态")
	drawText(318, y+14, 8.5, 71, 85, 105, "CPU")
	drawText(374, y+14, 8.5, 71, 85, 105, "内存")
	drawText(430, y+14, 8.5, 71, 85, 105, "磁盘")
	drawText(486, y+14, 8.5, 71, 85, 105, "组件版本")
	y += 22

	if len(data.Nodes) == 0 {
		drawText(48, y+16, 9, 100, 116, 139, "暂未纳管服务器节点。")
		y += 26
	} else {
		maxRows := len(data.Nodes)
		if maxRows > 12 {
			maxRows = 12
		}
		for i := 0; i < maxRows; i++ {
			n := data.Nodes[i]
			if i%2 == 1 {
				pdf.SetFillColor(248, 250, 252)
				pdf.RectFromUpperLeftWithStyle(40, y, 516, 22, "F")
			}
			pdf.SetStrokeColor(226, 232, 240)
			pdf.SetLineWidth(0.5)
			pdf.Line(40, y+22, 556, y+22)

			stLabel := "离线"
			stR, stG, stB := uint8(100), uint8(116), uint8(139)
			if n.Status == "online" {
				stLabel = "在线"
				stR, stG, stB = 21, 128, 61
			} else if n.Status == "warning" {
				stLabel = "预警"
				stR, stG, stB = 180, 83, 9
			}
			ver := strings.TrimSpace(n.AgentVersion)
			if ver == "" {
				ver = "-"
			}
			nameTrunc := n.Name
			if runes := []rune(nameTrunc); len(runes) > 10 {
				nameTrunc = string(runes[:10]) + ".."
			}
			drawText(48, y+14, 8.8, 15, 23, 42, nameTrunc)
			drawText(158, y+14, 8.5, 51, 65, 85, n.PublicIP)
			drawText(262, y+14, 8.5, stR, stG, stB, stLabel)
			drawText(318, y+14, 8.5, 2, 132, 199, fmt.Sprintf("%.1f%%", n.CPUUsage))
			drawText(374, y+14, 8.5, 79, 70, 229, fmt.Sprintf("%.1f%%", n.MemUsage))
			drawText(430, y+14, 8.5, 51, 65, 85, fmt.Sprintf("%.1f%%", n.DiskUsage))
			drawText(486, y+14, 8.5, 71, 85, 105, ver)
			y += 22
		}
	}

	ensureSpace := func(need float64) {
		if y+need > 775 {
			pdf.AddPage()
			y = 46
		}
	}

	// 3.5 Authorized People & IP Grants Section
	y += 22
	ensureSpace(70)
	pdf.SetFillColor(14, 165, 233)
	pdf.RectFromUpperLeftWithStyle(40, y-11, 3, 13, "F")
	drawText(50, y, 11.5, 15, 23, 42, fmt.Sprintf("实时授权人员与 IP 凭据明细（共 %d 人 / %d 条生效放行）", data.AuthorizedPersonCount, data.ActiveGrants))
	y += 14
	if len(data.AuthorizedPeople) == 0 {
		drawText(50, y+12, 9, 100, 116, 139, "当前暂无实时生效的授权放行记录。")
		y += 22
	} else {
		pdf.SetFillColor(241, 245, 249)
		pdf.RectFromUpperLeftWithStyle(40, y, 516, 20, "F")
		drawText(48, y+13, 8.2, 71, 85, 105, "授权人员")
		drawText(180, y+13, 8.2, 71, 85, 105, "有效 IP 凭据")
		drawText(260, y+13, 8.2, 71, 85, 105, "放行公网 IP 列表")
		y += 20
		for i, p := range data.AuthorizedPeople {
			if i >= 12 {
				break
			}
			ensureSpace(22)
			if i%2 == 1 {
				pdf.SetFillColor(248, 250, 252)
				pdf.RectFromUpperLeftWithStyle(40, y, 516, 20, "F")
			}
			pdf.SetStrokeColor(226, 232, 240)
			pdf.SetLineWidth(0.5)
			pdf.Line(40, y+20, 556, y+20)
			lbl := p.OwnerLabel
			if r := []rune(lbl); len(r) > 12 {
				lbl = string(r[:12]) + ".."
			}
			ipList := strings.Join(p.IPs, ", ")
			if r := []rune(ipList); len(r) > 42 {
				ipList = string(r[:42]) + ".."
			}
			drawText(48, y+13, 8.5, 15, 23, 42, lbl)
			drawText(180, y+13, 8.5, 2, 132, 199, fmt.Sprintf("%d 个 IP", p.ActiveIPCount))
			drawText(260, y+13, 8.2, 51, 65, 85, ipList)
			y += 20
		}
	}

	// 3.6 Today's Denied / Regional Block Summary
	y += 22
	ensureSpace(70)
	pdf.SetFillColor(225, 29, 72)
	pdf.RectFromUpperLeftWithStyle(40, y-11, 3, 13, "F")
	drawText(50, y, 11.5, 15, 23, 42, fmt.Sprintf("近 24 小时拒绝访问与地域拦截记录（共拦截 %d 次）", data.DeniedTodayTotal))
	y += 14
	if len(data.DeniedRegions) == 0 {
		drawText(50, y+12, 9, 100, 116, 139, "今日暂未记录到外部未授权拦截事件。")
		y += 22
	} else {
		pdf.SetFillColor(255, 241, 242)
		pdf.RectFromUpperLeftWithStyle(40, y, 516, 20, "F")
		drawText(48, y+13, 8.2, 159, 18, 57, "来源地区")
		drawText(170, y+13, 8.2, 159, 18, 57, "拦截次数")
		drawText(245, y+13, 8.2, 159, 18, 57, "代表拦截 IP")
		drawText(445, y+13, 8.2, 159, 18, 57, "最近拦截时间")
		y += 20
		for i, dr := range data.DeniedRegions {
			if i >= 12 {
				break
			}
			ensureSpace(22)
			if i%2 == 1 {
				pdf.SetFillColor(255, 245, 247)
				pdf.RectFromUpperLeftWithStyle(40, y, 516, 20, "F")
			}
			pdf.SetStrokeColor(255, 228, 230)
			pdf.SetLineWidth(0.5)
			pdf.Line(40, y+20, 556, y+20)
			ips := strings.Join(dr.SampleIPs, ", ")
			if r := []rune(ips); len(r) > 28 {
				ips = string(r[:28]) + ".."
			}
			drawText(48, y+13, 8.5, 136, 19, 55, dr.Region)
			drawText(170, y+13, 8.5, 190, 18, 60, fmt.Sprintf("%d 次", dr.Count))
			drawText(245, y+13, 8.2, 71, 85, 105, ips)
			drawText(445, y+13, 8.0, 100, 116, 139, dr.LatestAt)
			y += 20
		}
	}

	// 4. Key Findings Section
	y += 24
	ensureSpace(65)
	pdf.SetFillColor(79, 70, 229)
	pdf.RectFromUpperLeftWithStyle(40, y-11, 3, 13, "F")
	drawText(50, y, 11.5, 15, 23, 42, "巡检结论与处置建议")
	y += 18

	findings := make([]string, 0, 6)
	for _, h := range data.Highlights {
		if clean := strings.TrimSpace(h); clean != "" {
			findings = append(findings, clean)
		}
	}
	if len(findings) == 0 {
		if data.FiringAlerts == 0 && data.ExpiringTLS == 0 && (data.TotalBackups == 0 || data.HealthyBackups == data.TotalBackups) && data.OnlineNodes == data.TotalNodes {
			findings = append(findings, "今日全集群节点、零信任放行规则、对象存储只写备份与域名 SSL 证书均运行平稳，无需人工介入。")
		} else {
			if data.FiringAlerts > 0 {
				findings = append(findings, fmt.Sprintf("当前有 %d 条待处理安全或资源告警，请登录控制台及时核查。", data.FiringAlerts))
			}
			if data.ExpiringTLS > 0 {
				findings = append(findings, fmt.Sprintf("有 %d 个托管域名 SSL 证书即将到期或已过期，请尽快续签。", data.ExpiringTLS))
			}
			if data.TotalNodes > data.OnlineNodes {
				findings = append(findings, fmt.Sprintf("有 %d 台已登记服务器节点当前处于离线状态，请检查网络或监控组件状态。", data.TotalNodes-data.OnlineNodes))
			}
		}
	}
	for _, f := range findings {
		if y > 775 {
			break
		}
		drawText(50, y, 9.5, 51, 65, 85, "•  "+f)
		y += 18
	}

	// 5. Footer
	pdf.SetStrokeColor(220, 228, 238)
	pdf.SetLineWidth(0.6)
	pdf.Line(40, 795, 556, 795)
	drawText(40, 812, 8.2, 120, 134, 152, fmt.Sprintf("本报告由 %s 自动生成  |  每日只读运维与安全巡检归档", siteName))

	var out bytes.Buffer
	if err := pdf.Write(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func generateFallbackASCIIPDF(data DailySummaryData) []byte {
	var stream bytes.Buffer
	stream.WriteString("BT\n/F1 12 Tf\n42 780 Td\n18 TL\n")
	lines := []string{
		"AegisOps Daily Operations & Security Report",
		fmt.Sprintf("Date: %s | Generated: %s", data.ReportDate, data.GeneratedAt),
		fmt.Sprintf("Online Nodes: %d/%d | Avg CPU: %.1f%% | Avg Mem: %.1f%%", data.OnlineNodes, data.TotalNodes, data.AvgCPU, data.AvgMem),
		fmt.Sprintf("Active Grants: %d | Backups: %d/%d | Domains: %d | Alerts: %d", data.ActiveGrants, data.HealthyBackups, data.TotalBackups, data.TotalDomains, data.FiringAlerts),
	}
	for _, l := range lines {
		stream.WriteString(fmt.Sprintf("(%s) Tj T*\n", escapePDFString(sanitizePDFText(l))))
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
	senderName := strings.TrimSpace(cfg.SenderName)
	if senderName == "" {
		senderName = "AegisOps 海滩云卫"
	}
	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: %s <%s>\r\n", mime.BEncoding.Encode("UTF-8", senderName), cfg.User))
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
