import test from 'node:test';
import assert from 'node:assert/strict';
import {
  redactTxtValue,
  isBlockedPrivateOrMetadataIp,
  correlateDomainRecords,
  diffDnsSnapshots,
  checkDDoSAlignment,
  evaluateFailoverDrill,
} from '../src/lib/dnsEngine.ts';
import { buildDailyReportPDFBlob } from '../src/lib/pdfReport.ts';

test('Tickets 27-29: TXT redaction masks sensitive verification values while keeping non-TXT values intact', () => {
  const masked = redactTxtValue('TXT', 'v=spf1_secret_token_998127');
  assert.equal(masked.includes('secret_token'), false);
  assert.equal(masked.includes('[REDACTED]'), true);
  assert.equal(redactTxtValue('A', '203.0.113.88'), '203.0.113.88');
});

test('Ticket 30: Node correlation handles exact match, shared IP, proxied, CNAME cycle, and manual override', () => {
  const nodes = [
    { id: 1, name: 'tx-01', publicIp: '198.51.100.1', privateIp: '10.0.0.1' },
    { id: 2, name: 'tx-02', publicIp: '198.51.100.1', privateIp: '10.0.0.2' },
    { id: 3, name: 'hk-03', publicIp: '198.51.100.3', privateIp: '10.0.0.3' },
  ];

  const exact = correlateDomainRecords(
    'example.com',
    [{ id: '1', rr: '@', type: 'A', value: '198.51.100.3', line: '默认', ttl: 600, enabled: true, proxied: false }],
    nodes,
  );
  assert.equal(exact.status, 'matched');
  assert.equal(exact.needsConfirm, false);

  const shared = correlateDomainRecords(
    'example.com',
    [{ id: '1', rr: '@', type: 'A', value: '198.51.100.1', line: '默认', ttl: 600, enabled: true, proxied: false }],
    nodes,
  );
  assert.equal(shared.status, 'shared_ip');
  assert.equal(shared.needsConfirm, true);

  const proxied = correlateDomainRecords(
    'example.com',
    [{ id: '1', rr: '@', type: 'A', value: '203.0.113.10', line: 'global', ttl: 1, enabled: true, proxied: true }],
    nodes,
  );
  assert.equal(proxied.status, 'proxied');

  const cycle = correlateDomainRecords(
    'example.com',
    [
      { id: '1', rr: 'a', type: 'CNAME', value: 'b.example.com', line: '默认', ttl: 600, enabled: true, proxied: false },
      { id: '2', rr: 'b', type: 'CNAME', value: 'a.example.com', line: '默认', ttl: 600, enabled: true, proxied: false },
    ],
    nodes,
  );
  assert.equal(cycle.status, 'cname_cycle');

  const manual = correlateDomainRecords('example.com', [], nodes, 3);
  assert.equal(manual.status, 'manual_override');
  assert.equal(manual.matchedNodes[0].id, 3);
});

test('Ticket 31: Snapshot diff suppresses baseline and partial-page failures, classifies P1/P2, and redacts TXT', () => {
  const prev = [
    { id: '1', rr: 'www', type: 'A', value: '203.0.113.88', line: '默认', ttl: 600, enabled: true, proxied: false },
    { id: '2', rr: '_verify', type: 'TXT', value: 'v=spf1_old_secret_111111', line: '默认', ttl: 600, enabled: true, proxied: false },
  ];
  // Baseline & incomplete pagination MUST NOT emit alerts
  assert.equal(diffDnsSnapshots(prev, [], true, true).length, 0);
  assert.equal(diffDnsSnapshots(prev, [], false, false).length, 0);

  const curr = [
    { id: '1', rr: 'www', type: 'A', value: '198.51.100.5', line: '默认', ttl: 60, enabled: true, proxied: false },
    { id: '2', rr: '_verify', type: 'TXT', value: 'v=spf1_new_secret_999999', line: '默认', ttl: 600, enabled: true, proxied: false },
  ];
  const diffs = diffDnsSnapshots(prev, curr, false, true);
  assert.equal(diffs.length, 2);
  const wwwDiff = diffs.find((d) => d.rr === 'www');
  const txtDiff = diffs.find((d) => d.recordType === 'TXT');
  assert.equal(wwwDiff.severity, 'P1');
  assert.equal(txtDiff.severity, 'P2');
  assert.equal(txtDiff.diffSummary.includes('new_secret_999999'), false);
});

test('Ticket 32: TLS SSRF protection blocks private, loopback, CGNAT, and cloud metadata IPs', () => {
  for (const ip of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.100.100.200', '::1']) {
    assert.equal(isBlockedPrivateOrMetadataIp(ip), true, `should block ${ip}`);
  }
  assert.equal(isBlockedPrivateOrMetadataIp('203.0.113.88'), false);
});

test('Ticket 34 (linked 24-26): DDoS alignment catches direct-origin leaks and missing IPv6 protection', () => {
  const profile = {
    id: 1,
    name: 'Tencent Anti-DDoS',
    provider: '腾讯云高防',
    instanceId: 'bgpip-1',
    accessMode: '代理转发',
    expectedTarget: '203.0.113.88',
    originIps: ['119.29.88.142'],
    backToOriginCidrs: '101.226.103.0/24',
    capacityGbps: 100,
    verifiedByVendor: true,
    emergencyContact: 'sre',
  };

  const leak = checkDDoSAlignment(
    [{ id: '1', rr: '@', type: 'A', value: '119.29.88.142', line: '默认', ttl: 600, enabled: true, proxied: false }],
    profile,
  );
  assert.equal(leak.state, 'direct_origin_suspected');

  const ipv6Leak = checkDDoSAlignment(
    [
      { id: '1', rr: '@', type: 'A', value: '203.0.113.88', line: '默认', ttl: 600, enabled: true, proxied: false },
      { id: '2', rr: '@', type: 'AAAA', value: '2408:4001::1', line: '默认', ttl: 600, enabled: true, proxied: false },
    ],
    profile,
  );
  assert.equal(ipv6Leak.state, 'missing_ipv6_protection');

  const ok = checkDDoSAlignment(
    [{ id: '1', rr: '@', type: 'A', value: '203.0.113.88', line: '默认', ttl: 600, enabled: true, proxied: false }],
    profile,
  );
  assert.equal(ok.state, 'protected');
});

test('Ticket 34: Failover drill enforces quorum, jitter threshold, cooldown, and blocks naked-origin fallback', () => {
  const base = {
    rr: 'www',
    primaryTarget: '203.0.113.88',
    backupTarget: '203.0.113.99',
    originIps: ['119.29.88.142'],
    failThreshold: 3,
    consecutiveFailures: 3,
    cooldownSeconds: 300,
    secondsSinceLastSwitch: 400,
    ttl: 600,
    probes: [
      { region: 'gz', healthy: false },
      { region: 'sh', healthy: false },
      { region: 'hk', healthy: true },
    ],
    dryRunOnly: true,
    blockNakedOriginFallback: true,
  };

  // Naked origin fallback MUST be blocked
  const naked = evaluateFailoverDrill({ ...base, backupTarget: '119.29.88.142' });
  assert.equal(naked.allowed, false);
  assert.equal(naked.mode, 'blocked');

  // Single-probe failure MUST be blocked (quorum protection)
  const singleFail = evaluateFailoverDrill({
    ...base,
    probes: [
      { region: 'gz', healthy: false },
      { region: 'sh', healthy: true },
      { region: 'hk', healthy: true },
    ],
  });
  assert.equal(singleFail.allowed, false);

  // Jitter (< threshold) MUST be blocked
  const jitter = evaluateFailoverDrill({ ...base, consecutiveFailures: 2 });
  assert.equal(jitter.allowed, false);

  // Cooldown active MUST be blocked
  const cooling = evaluateFailoverDrill({ ...base, secondsSinceLastSwitch: 120 });
  assert.equal(cooling.allowed, false);

  // Valid drill passes in strict read-only dry_run mode with rollback plan & TTL advisory
  const ok = evaluateFailoverDrill(base);
  assert.equal(ok.allowed, true);
  assert.equal(ok.mode, 'dry_run');
  assert.equal(ok.rollbackPlan.includes('203.0.113.88'), true);
});

test('Daily PDF report generator produces valid PDF 1.4 binary with summary metrics', async () => {
  const blob = buildDailyReportPDFBlob({
    reportDate: '2026-12-30',
    generatedAt: '2026-12-30 08:00:00',
    totalNodes: 5,
    onlineNodes: 5,
    avgCpu: 36.1,
    avgMem: 61.6,
    activeGrants: 4,
    healthyBackups: 3,
    totalBackups: 4,
    totalDomains: 3,
    expiringTls: 1,
    firingAlerts: 2,
    highlights: ['P1 backup size drop on vendor-hk-app-01'],
  });
  const text = await blob.text();
  assert.equal(blob.type, 'application/pdf');
  assert.equal(text.startsWith('%PDF-1.4'), true);
  assert.equal(text.includes('%%EOF'), true);
  assert.equal(text.includes('5/5 Online'), true);
});
