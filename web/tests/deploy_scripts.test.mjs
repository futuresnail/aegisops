import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');
const checkHealthScript = path.join(repoRoot, 'deploy', 'scripts', 'check-health.sh');
const initTlsScript = path.join(repoRoot, 'deploy', 'scripts', 'init-tls.sh');

function runBash(args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('bash', args, {
      cwd: opts.cwd || repoRoot,
      env: {
        ...process.env,
        HTTP_PROXY: '',
        http_proxy: '',
        HTTPS_PROXY: '',
        https_proxy: '',
        ALL_PROXY: '',
        all_proxy: '',
        NO_PROXY: '127.0.0.1,localhost,ops.test.local',
        no_proxy: '127.0.0.1,localhost,ops.test.local',
        ...(opts.env || {}),
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString(); });
    child.stderr.on('data', (c) => { stderr += c.toString(); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

function copyDeployDir(dstRoot) {
  const dstDeploy = path.join(dstRoot, 'deploy');
  fs.mkdirSync(path.join(dstDeploy, 'scripts'), { recursive: true });
  for (const rel of [
    'deploy/docker-compose.yml',
    'deploy/init-secrets.sh',
    'deploy/install-center.sh',
    'deploy/scripts/init-tls.sh',
    'deploy/scripts/check-health.sh',
  ]) {
    fs.copyFileSync(path.join(repoRoot, rel), path.join(dstRoot, rel));
  }
}

test('install-center.sh --prepare-only succeeds for sqlite, mysql, and postgres without sourcing .env or leaking secrets', async () => {
  for (const profile of ['', 'mysql', 'postgres']) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-center-${profile || 'sqlite'}-`));
    try {
      copyDeployDir(tmpDir);
      const res = await runBash(
        ['deploy/install-center.sh', '--prepare-only', '--public-url', 'https://ops.test.local'],
        {
          cwd: tmpDir,
          env: { AEGIS_DB_PROFILE: profile },
        },
      );
      assert.equal(res.status, 0, `profile=${profile} failed: stdout=${res.stdout} stderr=${res.stderr}`);

      const envPath = path.join(tmpDir, 'deploy', '.env');
      const envContent = fs.readFileSync(envPath, 'utf8');
      const mode = fs.statSync(envPath).mode & 0o777;
      assert.equal(mode, 0o600, '.env must be 0600');

      // Extract actual secrets and verify NONE appear in stdout or stderr
      for (const key of ['OPS_ADMIN_PASS', 'OPS_JWT_SECRET', 'OPS_ENCRYPT_KEY', 'MYSQL_PASSWORD', 'PG_PASSWORD']) {
        const match = envContent.match(new RegExp(`^${key}=(.+)$`, 'm'));
        assert.ok(match && match[1], `${key} must be generated`);
        assert.equal(res.stdout.includes(match[1]), false, `${key} leaked to stdout!`);
        assert.equal(res.stderr.includes(match[1]), false, `${key} leaked to stderr!`);
      }

      if (profile === 'mysql') {
        assert.match(envContent, /^OPS_DB_DRIVER=mysql$/m);
        assert.match(envContent, /^OPS_DB_DSN=ops_monitor:.+@tcp\(mysql:3306\)\/ops_monitor\?charset=utf8mb4&parseTime=True&loc=Local$/m);
      } else if (profile === 'postgres') {
        assert.match(envContent, /^OPS_DB_DRIVER=postgres$/m);
        assert.match(envContent, /^OPS_DB_DSN=host=postgres user=ops_monitor password=.+ dbname=ops_monitor port=5432 sslmode=disable TimeZone=Asia\/Shanghai$/m);
      } else {
        assert.match(envContent, /^OPS_DB_DRIVER=sqlite$/m);
        assert.match(envContent, /^OPS_DB_DSN=\/data\/aegisops\.db$/m);
      }

      // Run a second time WITHOUT AEGIS_DB_PROFILE to verify idempotency and that existing mysql/postgres is NOT reset to sqlite
      const res2 = await runBash(
        ['deploy/install-center.sh', '--prepare-only', '--public-url', 'https://ops.test.local'],
        {
          cwd: tmpDir,
          env: { AEGIS_DB_PROFILE: '' },
        },
      );
      assert.equal(res2.status, 0, `2nd run profile=${profile} failed: ${res2.stderr}`);
      assert.match(res2.stdout, /SELF_SIGNED=1/);
      const envAfter2 = fs.readFileSync(envPath, 'utf8');
      if (profile === 'mysql') {
        assert.match(envAfter2, /^OPS_DB_DRIVER=mysql$/m, 're-run without profile must preserve mysql');
        assert.match(res2.stdout, /COMPOSE_PROFILE=mysql/, 'built-in mysql re-run must preserve compose profile');
      } else if (profile === 'postgres') {
        assert.match(envAfter2, /^OPS_DB_DRIVER=postgres$/m, 're-run without profile must preserve postgres');
        assert.match(res2.stdout, /COMPOSE_PROFILE=postgres/, 'built-in postgres re-run must preserve compose profile');
      }

      // Simulate external DB mode (OPS_DB_MODE=existing): MUST NOT enable local compose DB profile
      if (profile === 'mysql') {
        fs.writeFileSync(envPath, envAfter2.replace(/^OPS_DB_MODE=create$/m, 'OPS_DB_MODE=existing'), { mode: 0o600 });
        const resExt = await runBash(
          ['deploy/install-center.sh', '--prepare-only', '--public-url', 'https://ops.test.local'],
          { cwd: tmpDir, env: { AEGIS_DB_PROFILE: '' } },
        );
        assert.equal(resExt.status, 0, `external mode failed: ${resExt.stderr}`);
        assert.match(resExt.stdout, /COMPOSE_PROFILE=none/, 'external DB mode must not start local DB container');

        // Simulate upgrading an older .env missing OPS_NGINX_RELOAD_TOKEN -> MUST auto-backfill securely
        const strippedEnv = fs.readFileSync(envPath, 'utf8').replace(/^OPS_NGINX_RELOAD_TOKEN=.*\n?/m, '');
        fs.writeFileSync(envPath, strippedEnv, { mode: 0o600 });
        const resUpgrade = await runBash(
          ['deploy/install-center.sh', '--prepare-only', '--public-url', 'https://ops.test.local'],
          { cwd: tmpDir, env: { AEGIS_DB_PROFILE: '' } },
        );
        assert.equal(resUpgrade.status, 0, `upgrade backfill failed: ${resUpgrade.stderr}`);
        const upgradedEnv = fs.readFileSync(envPath, 'utf8');
        const tokMatch = upgradedEnv.match(/^OPS_NGINX_RELOAD_TOKEN=([0-9a-f]{48})$/m);
        assert.ok(tokMatch, 'OPS_NGINX_RELOAD_TOKEN must be auto-backfilled as 48 hex chars');
        assert.equal(resUpgrade.stdout.includes(tokMatch[1]), false, 'backfilled reload token must not leak to stdout');
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test('check-health.sh verifies HTTPS domain with --resolve + --cacert and rejects 301, HTML, 503, and bad JSON', async () => {
  const sslDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-tls-health-'));
  try {
    const tlsRes = await runBash([initTlsScript, '--ssl-dir', sslDir, '--host', 'https://ops.test.local']);
    assert.equal(tlsRes.status, 0, `init-tls failed: ${tlsRes.stderr}`);
    const certPath = path.join(sslDir, 'server.crt');
    const keyPath = path.join(sslDir, 'server.key');
    assert.equal(fs.statSync(keyPath).mode & 0o777, 0o600);

    // 1. HTTPS server with real cert for ops.test.local
    const httpsSrv = https.createServer(
      { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) },
      (req, res) => {
        if (req.url === '/api/health') {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ status: 'ok', time: new Date().toISOString() }));
          return;
        }
        res.writeHead(404);
        res.end('not found');
      },
    );
    await new Promise((r) => httpsSrv.listen(0, '127.0.0.1', r));
    const httpsPort = httpsSrv.address().port;

    try {
      // Valid domain + --resolve + --cacert MUST pass
      const okRes = await runBash([
        checkHealthScript,
        '--url', `https://ops.test.local:${httpsPort}/api/health`,
        '--resolve', `ops.test.local:${httpsPort}:127.0.0.1`,
        '--cacert', certPath,
      ]);
      assert.equal(okRes.status, 0, `expected HTTPS health check pass: ${okRes.stderr}`);
      assert.match(okRes.stdout, /HEALTH OK/);

      // Wrong hostname MUST fail certificate verification
      const badHostRes = await runBash([
        checkHealthScript,
        '--url', `https://wrong.test.local:${httpsPort}/api/health`,
        '--resolve', `wrong.test.local:${httpsPort}:127.0.0.1`,
        '--cacert', certPath,
      ]);
      assert.notEqual(badHostRes.status, 0, 'expected non-zero on hostname mismatch');
    } finally {
      httpsSrv.close();
    }

    // 2. HTTP failure branches: 301, HTML, 503, wrong JSON
    const httpSrv = http.createServer((req, res) => {
      if (req.url === '/301') {
        res.writeHead(301, { Location: 'https://ops.test.local/api/health' });
        res.end();
      } else if (req.url === '/html') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<!doctype html><html><body>SPA</body></html>');
      } else if (req.url === '/503') {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'starting' }));
      } else if (req.url === '/badjson') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'degraded' }));
      }
    });
    await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
    const httpPort = httpSrv.address().port;

    try {
      for (const [route, expectedErr] of [
        ['/301', /301/],
        ['/html', /非 JSON|HTML/i],
        ['/503', /503/],
        ['/badjson', /JSON 校验未通过/],
      ]) {
        const failRes = await runBash([checkHealthScript, '--url', `http://127.0.0.1:${httpPort}${route}`]);
        assert.notEqual(failRes.status, 0, `expected failure on ${route}`);
        assert.match(failRes.stderr, expectedErr);
      }
    } finally {
      httpSrv.close();
    }
  } finally {
    fs.rmSync(sslDir, { recursive: true, force: true });
  }
});
