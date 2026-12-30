export interface DailyReportSnapshot {
  reportDate: string;
  generatedAt: string;
  totalNodes: number;
  onlineNodes: number;
  avgCpu: number;
  avgMem: number;
  activeGrants: number;
  healthyBackups: number;
  totalBackups: number;
  totalDomains: number;
  expiringTls: number;
  firingAlerts: number;
  highlights: string[];
}

function escapePdfStr(s: string): string {
  return s
    .replace(/[^\x20-\x7e]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function strToBytes(s: string): Uint8Array {
  const arr = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) arr[i] = s.charCodeAt(i) & 0xff;
  return arr;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/**
 * Renders a high-DPI Chinese executive daily operations report onto an offscreen canvas
 * and embeds the JPEG natively as a PDF 1.4 /XObject /Image so every Chinese character
 * renders crisply in any PDF reader without needing 10MB external CJK font files.
 */
function buildChineseCanvasPdfBlob(data: DailyReportSnapshot): Blob | null {
  if (typeof document === 'undefined') return null;
  const W = 1190;
  const H = 1684;
  const canvas = document.createElement('canvas');
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;

  const fontSans = '"PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", -apple-system, sans-serif';

  // White paper background
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, W, H);

  // Executive dark-navy header banner
  const headGrad = ctx.createLinearGradient(0, 0, W, 210);
  headGrad.addColorStop(0, '#0a1628');
  headGrad.addColorStop(1, '#102d4f');
  ctx.fillStyle = headGrad;
  ctx.fillRect(0, 0, W, 210);

  // Accent bar
  ctx.fillStyle = '#38bdf8';
  ctx.fillRect(64, 56, 8, 92);

  ctx.fillStyle = '#ffffff';
  ctx.font = `700 40px ${fontSans}`;
  ctx.fillText('AegisOps 海滩云卫 · 每日运维安全日报', 92, 102);

  ctx.fillStyle = '#94a3b8';
  ctx.font = `400 22px ${fontSans}`;
  ctx.fillText(`报告日期：${data.reportDate}    |    生成时间：${data.generatedAt}    |    多云零信任巡检`, 92, 146);

  // 4 KPI Cards
  const kpis = [
    { label: '在线主机节点', value: `${data.onlineNodes} / ${data.totalNodes}`, sub: `均载 CPU ${data.avgCpu.toFixed(1)}% · 内存 ${data.avgMem.toFixed(1)}%`, color: '#0284c7' },
    { label: '待处理告警', value: `${data.firingAlerts} 条`, sub: data.firingAlerts > 0 ? '请优先处理 P1 高危事件' : '全集群状态健康', color: data.firingAlerts > 0 ? '#e11d48' : '#059669' },
    { label: '对象存储只写备份', value: `${data.healthyBackups} / ${data.totalBackups}`, sub: 'SHA-256 校验与体积巡检（需云端版本控制/WORM）', color: '#4f46e5' },
    { label: '门禁放行与域名', value: `${data.activeGrants} / ${data.totalDomains}`, sub: `生效白名单 ${data.activeGrants} · 证书预警 ${data.expiringTls}`, color: '#0d9488' },
  ];

  const cardW = 248;
  const cardH = 148;
  const startX = 64;
  const gap = 23;
  kpis.forEach((k, i) => {
    const x = startX + i * (cardW + gap);
    const y = 250;
    ctx.fillStyle = '#f8fafc';
    ctx.strokeStyle = '#e2e8f0';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.roundRect(x, y, cardW, cardH, 12);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = k.color;
    ctx.fillRect(x, y + 18, 6, 36);

    ctx.fillStyle = '#64748b';
    ctx.font = `500 20px ${fontSans}`;
    ctx.fillText(k.label, x + 22, y + 42);

    ctx.fillStyle = '#0f172a';
    ctx.font = `700 36px ${fontSans}`;
    ctx.fillText(k.value, x + 22, y + 94);

    ctx.fillStyle = '#64748b';
    ctx.font = `400 16px ${fontSans}`;
    ctx.fillText(k.sub, x + 22, y + 128);
  });

  // Section 1: 巡检模块明细
  let cursorY = 468;
  ctx.fillStyle = '#0f172a';
  ctx.font = `700 28px ${fontSans}`;
  ctx.fillText('一、多云基础设施与安全模块巡检总览', 64, cursorY);

  cursorY += 26;
  const rows = [
    ['1. 多云主机集群', `${data.onlineNodes}/${data.totalNodes} 台在线`, `平均 CPU ${data.avgCpu.toFixed(1)}%，平均内存 ${data.avgMem.toFixed(1)}%，心跳上报正常`],
    ['2. 零信任访问门禁', `${data.activeGrants} 条生效规则`, 'Nginx 444 隐身门禁运行中，SSH 默认 DROP，动态宽带 IP 到期自动回收'],
    ['3. 对象存储只写备份', `${data.healthyBackups}/${data.totalBackups} 项健康`, '本地压缩(.tar.gz)与 SHA-256 经 HTTPS 上传(尚无客户端加密)，需云端版本控制/WORM与恢复验证'],
    ['4. 域名与 TLS 证书', `${data.totalDomains} 个托管域名`, `当前 ${data.expiringTls} 个证书临近到期，已持续监控 DNS 解析漂移与高防联动`],
    ['5. 安全告警与审计', `${data.firingAlerts} 条待处理告警`, '三层登录认证（拼图 + 2FA + 短信/邮箱）与全量审计时间线已开启'],
  ];

  // Table header
  ctx.fillStyle = '#f1f5f9';
  ctx.fillRect(64, cursorY, W - 128, 52);
  ctx.fillStyle = '#475569';
  ctx.font = `600 20px ${fontSans}`;
  ctx.fillText('巡检模块', 86, cursorY + 34);
  ctx.fillText('当前状态', 360, cursorY + 34);
  ctx.fillText('详细说明', 590, cursorY + 34);
  cursorY += 52;

  rows.forEach(([mod, st, desc], idx) => {
    ctx.fillStyle = idx % 2 === 0 ? '#ffffff' : '#fafcff';
    ctx.fillRect(64, cursorY, W - 128, 66);
    ctx.strokeStyle = '#e2e8f0';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(64, cursorY + 66);
    ctx.lineTo(W - 64, cursorY + 66);
    ctx.stroke();

    ctx.fillStyle = '#0f172a';
    ctx.font = `600 20px ${fontSans}`;
    ctx.fillText(mod, 86, cursorY + 41);

    ctx.fillStyle = '#0369a1';
    ctx.font = `600 20px ${fontSans}`;
    ctx.fillText(st, 360, cursorY + 41);

    ctx.fillStyle = '#475569';
    ctx.font = `400 18px ${fontSans}`;
    ctx.fillText(desc, 590, cursorY + 41);
    cursorY += 66;
  });

  // Section 2: 重点告警与待办事项
  cursorY += 68;
  ctx.fillStyle = '#0f172a';
  ctx.font = `700 28px ${fontSans}`;
  ctx.fillText('二、今日重点告警与待处理事项', 64, cursorY);
  cursorY += 28;

  const items =
    data.highlights.length > 0
      ? data.highlights
      : ['全部受控节点、备份任务与证书均处于健康状态，无高危异常待办。'];

  items.slice(0, 6).forEach((item) => {
    ctx.fillStyle = data.highlights.length > 0 ? '#fff1f2' : '#ecfdf5';
    ctx.strokeStyle = data.highlights.length > 0 ? '#fecdd3' : '#a7f3d0';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.roundRect(64, cursorY, W - 128, 64, 10);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = data.highlights.length > 0 ? '#be123c' : '#047857';
    ctx.font = `500 21px ${fontSans}`;
    ctx.fillText(`•  ${item}`, 88, cursorY + 40);
    cursorY += 78;
  });

  // Section 3: 运维安全建议
  cursorY = Math.max(cursorY + 36, 1340);
  ctx.fillStyle = '#f8fafc';
  ctx.strokeStyle = '#cbd5e1';
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.roundRect(64, cursorY, W - 128, 170, 12);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = '#0f172a';
  ctx.font = `700 22px ${fontSans}`;
  ctx.fillText('三、安全基线与巡检建议', 90, cursorY + 44);
  ctx.fillStyle = '#475569';
  ctx.font = `400 19px ${fontSans}`;
  ctx.fillText('1. 建议定期复核高防 IP 与域名解析一致性，避免源站 IP 意外直连暴露。', 90, cursorY + 86);
  ctx.fillText('2. 若备份任务出现体积骤降超过 30%，请立即在对象存储控制台校验历史有效恢复点。', 90, cursorY + 122);
  ctx.fillText('3. 临时外协或家用宽带放行建议使用一次性邀请链接，到期自动撤销不留隐患。', 90, cursorY + 156);

  // Footer
  ctx.fillStyle = '#94a3b8';
  ctx.font = `400 18px ${fontSans}`;
  ctx.fillText('本报告由 AegisOps 海滩云卫自动生成并投递至管理员绑定邮箱 · 机密运维资料请妥善保管', 64, H - 48);
  ctx.fillText('第 1 / 1 页', W - 150, H - 48);

  const dataUrl = canvas.toDataURL('image/jpeg', 0.92);
  const b64 = dataUrl.split(',')[1];
  if (!b64) return null;
  const jpgBytes = base64ToBytes(b64);

  // Assemble PDF 1.4 binary wrapping the JPEG image on A4 (595 x 842 pt)
  const chunks: Uint8Array[] = [];
  const offsets: number[] = [0];
  let len = 0;

  const pushBytes = (b: Uint8Array) => {
    chunks.push(b);
    len += b.length;
  };
  const pushStr = (s: string) => pushBytes(strToBytes(s));

  pushStr('%PDF-1.4\n%\xFF\xFF\xFF\xFF\n');

  const pushObj = (id: number, body: string) => {
    offsets[id] = len;
    pushStr(`${id} 0 obj\n${body}\nendobj\n`);
  };

  pushObj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  pushObj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  pushObj(
    3,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>',
  );

  // Object 4: JPEG image stream
  offsets[4] = len;
  pushStr(
    `4 0 obj\n<< /Type /XObject /Subtype /Image /Width ${W} /Height ${H} /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${jpgBytes.length} >>\nstream\n`,
  );
  pushBytes(jpgBytes);
  pushStr('\nendstream\nendobj\n');

  const contentStream = 'q\n595 0 0 842 0 0 cm\n/Im0 Do\nQ\n';
  pushObj(5, `<< /Length ${contentStream.length} >>\nstream\n${contentStream}endstream`);

  const xrefPos = len;
  let xref = 'xref\n0 6\n0000000000 65535 f \n';
  for (let i = 1; i <= 5; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  pushStr(xref);

  const blobParts: BlobPart[] = chunks.map((u8) => {
    const ab = new ArrayBuffer(u8.byteLength);
    new Uint8Array(ab).set(u8);
    return ab;
  });
  return new Blob(blobParts, { type: 'application/pdf' });
}

/**
 * Generates a valid, self-contained PDF 1.4 binary Blob.
 * In browser environments, renders a full Chinese executive report via high-DPI Canvas + JPEG XObject.
 * In headless Node.js unit tests (no DOM), falls back to a lightweight PDF 1.4 text stream.
 */
export function buildDailyReportPDFBlob(data: DailyReportSnapshot): Blob {
  const canvasBlob = buildChineseCanvasPdfBlob(data);
  if (canvasBlob) return canvasBlob;

  const lines = [
    'AegisOps Daily Infrastructure & Security Report',
    `Report Date: ${data.reportDate}   |   Generated: ${data.generatedAt}`,
    '------------------------------------------------------------------------',
    `1. Multi-Cloud Nodes   : ${data.onlineNodes}/${data.totalNodes} Online (Avg CPU ${data.avgCpu.toFixed(1)}%, Mem ${data.avgMem.toFixed(1)}%)`,
    `2. Zero-Trust Access   : ${data.activeGrants} Active IP Allowlist Entries`,
    `3. Ransomware Backups  : ${data.healthyBackups}/${data.totalBackups} Healthy (Write-Only COS/S3)`,
    `4. Domains & TLS Certs : ${data.totalDomains} Domains (${data.expiringTls} Expiring TLS Certs)`,
    `5. Alerts & Security   : ${data.firingAlerts} Firing Alerts`,
    '------------------------------------------------------------------------',
    'Key Highlights:',
    ...(data.highlights.length > 0
      ? data.highlights.map((h) => `  - ${h}`)
      : ['  - All monitored systems are healthy.']),
    '------------------------------------------------------------------------',
    'Generated by AegisOps Daily Report Engine.',
  ];

  let stream = 'BT\n/F1 12 Tf\n48 760 Td\n18 TL\n';
  lines.forEach((line, i) => {
    if (i === 0) stream += '/F1 16 Tf\n';
    else if (i === 1) stream += '/F1 10 Tf\n';
    else if (i === 3) stream += '/F1 11 Tf\n';
    stream += `(${escapePdfStr(line)}) Tj T*\n`;
  });
  stream += 'ET\n';

  const parts: string[] = ['%PDF-1.4\n'];
  const offsets: number[] = [0];
  let len = parts[0].length;

  const pushObj = (id: number, body: string) => {
    offsets[id] = len;
    const chunk = `${id} 0 obj\n${body}\nendobj\n`;
    parts.push(chunk);
    len += chunk.length;
  };

  pushObj(1, '<< /Type /Catalog /Pages 2 0 R >>');
  pushObj(2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>');
  pushObj(
    3,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
  );
  pushObj(4, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
  pushObj(5, `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);

  const xrefPos = len;
  let xref = 'xref\n0 6\n0000000000 65535 f \n';
  for (let i = 1; i <= 5; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  parts.push(xref);

  return new Blob(parts, { type: 'application/pdf' });
}
