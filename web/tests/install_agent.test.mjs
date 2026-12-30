import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');
const installScriptPath = path.join(repoRoot, 'deploy', 'scripts', 'install-agent.sh');
const nginxConfPath = path.join(repoRoot, 'deploy', 'nginx', 'center-dashboard.conf');
const dockerfileWebPath = path.join(repoRoot, 'deploy', 'Dockerfile.web');

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function runInstaller(args) {
  return new Promise((resolve, reject) => {
    const child = spawn('bash', [installScriptPath, ...args], {
      env: {
        ...process.env,
        HTTP_PROXY: '',
        http_proxy: '',
        HTTPS_PROXY: '',
        https_proxy: '',
        ALL_PROXY: '',
        all_proxy: '',
        NO_PROXY: '127.0.0.1,localhost',
        no_proxy: '127.0.0.1,localhost',
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk.toString(); });
    child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    child.on('error', reject);
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

test('nginx config and Dockerfile.web isolate /deploy/install-agent.sh and /downloads/ without exposing deploy/', () => {
  const nginxConf = fs.readFileSync(nginxConfPath, 'utf8');
  const dockerfile = fs.readFileSync(dockerfileWebPath, 'utf8');

  assert.match(nginxConf, /location\s*=\s*\/deploy\/install-agent\.sh\s*\{/);
  assert.match(nginxConf, /location\s*\^~\s*\/deploy\/\s*\{\s*return 404;\s*\}/);
  assert.match(nginxConf, /location\s*\^~\s*\/downloads\/\s*\{[\s\S]*?try_files\s+\$uri\s+=404;/);

  assert.match(dockerfile, /GOOS=linux\s+GOARCH=amd64\s+go build[\s\S]*ops-agent-linux-amd64/);
  assert.match(dockerfile, /GOOS=linux\s+GOARCH=arm64\s+go build[\s\S]*ops-agent-linux-arm64/);
  assert.match(dockerfile, /sha256sum\s+ops-agent-linux-amd64\s*>\s*ops-agent-linux-amd64\.sha256/);
  assert.match(dockerfile, /COPY\s+deploy\/scripts\/install-agent\.sh\s+\/usr\/share\/nginx\/downloads\/install-agent\.sh/);
  assert.doesNotMatch(dockerfile, /COPY\s+deploy\/\s/);
});

test('install-agent.sh aborts on HTTP 404 and does not write target binary', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-agent-404-'));
  const { server, url } = await startMockServer((req, res) => {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('404 Not Found');
  });

  try {
    const res = await runInstaller([
      '--server', url,
      '--token', 'test-token-404',
      '--arch', 'amd64',
      '--install-dir', tmpDir,
      '--download-only',
    ]);
    assert.notEqual(res.status, 0, 'Expected non-zero exit code on 404');
    assert.equal(fs.existsSync(path.join(tmpDir, 'ops-agent')), false);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-agent.sh rejects HTTP 200 HTML SPA fallback page', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-agent-html-'));
  const { server, url } = await startMockServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>AegisOps</title></head><body>SPA</body></html>');
  });

  try {
    const res = await runInstaller([
      '--server', url,
      '--token', 'test-token-html',
      '--arch', 'amd64',
      '--install-dir', tmpDir,
      '--download-only',
    ]);
    assert.notEqual(res.status, 0, 'Expected non-zero exit code on HTML fallback');
    assert.match(res.stderr, /not a valid Linux ELF binary/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ops-agent')), false);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-agent.sh rejects ELF binary when SHA-256 checksum mismatches', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-agent-badsha-'));
  const fakeElf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]), Buffer.from('mock-agent-payload')]);
  const wrongSha = '0'.repeat(64);

  const { server, url } = await startMockServer((req, res) => {
    if (req.url === '/downloads/ops-agent-linux-amd64') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(fakeElf);
      return;
    }
    if (req.url === '/downloads/ops-agent-linux-amd64.sha256') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`${wrongSha}  ops-agent-linux-amd64\n`);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  try {
    const res = await runInstaller([
      '--server', url,
      '--token', 'test-token-badsha',
      '--arch', 'amd64',
      '--install-dir', tmpDir,
      '--download-only',
    ]);
    assert.notEqual(res.status, 0, 'Expected non-zero exit code on SHA-256 mismatch');
    assert.match(res.stderr, /SHA-256 mismatch/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ops-agent')), false);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-agent.sh rejects ELF binary when .sha256 file is missing (mandatory by default)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-agent-nosha-'));
  const fakeElf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]), Buffer.from('mock-agent-payload')]);

  const { server, url } = await startMockServer((req, res) => {
    if (req.url === '/downloads/ops-agent-linux-amd64') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(fakeElf);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  try {
    const res = await runInstaller([
      '--server', url,
      '--register-token', 'reg_test_nosha',
      '--arch', 'amd64',
      '--install-dir', tmpDir,
      '--download-only',
    ]);
    assert.notEqual(res.status, 0, 'Expected non-zero exit code when .sha256 is missing');
    assert.match(res.stderr, /SHA-256 checksum file missing/i);
    assert.equal(fs.existsSync(path.join(tmpDir, 'ops-agent')), false);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-agent.sh succeeds when valid ELF binary and matching SHA-256 are served', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-agent-ok-'));
  const fakeElf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]), Buffer.from('valid-agent-binary-arm64')]);
  const expectedSha = crypto.createHash('sha256').update(fakeElf).digest('hex');

  const { server, url } = await startMockServer((req, res) => {
    if (req.url === '/deploy/install-agent.sh') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(fs.readFileSync(installScriptPath, 'utf8'));
      return;
    }
    if (req.url?.startsWith('/deploy/')) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('404 Not Found');
      return;
    }
    if (req.url === '/downloads/ops-agent-linux-arm64') {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.end(fakeElf);
      return;
    }
    if (req.url === '/downloads/ops-agent-linux-arm64.sha256') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(`${expectedSha}  ops-agent-linux-arm64\n`);
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  try {
    const res = await runInstaller([
      '--server', `${url}/`,
      '--token', 'test-token-ok',
      '--arch', 'arm64',
      '--install-dir', tmpDir,
      '--download-only',
      '--require-sha256',
    ]);
    assert.equal(res.status, 0, `Expected exit 0, stderr: ${res.stderr}`);
    assert.match(res.stdout, new RegExp(`SHA-256 verified: ${expectedSha}`));
    const installedPath = path.join(tmpDir, 'ops-agent');
    assert.equal(fs.existsSync(installedPath), true);
    assert.deepEqual(fs.readFileSync(installedPath), fakeElf);
    assert.equal((fs.statSync(installedPath).mode & 0o111) !== 0, true);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
