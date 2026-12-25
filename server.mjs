import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.join(__dirname, 'dist');
const PORT = Number(process.env.PORT || 4173);

const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

const SERVICE_MAP = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  135: 'MSRPC',
  139: 'NetBIOS',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  1433: 'MSSQL',
  1521: 'Oracle',
  3000: 'Node/Web Dev',
  3306: 'MySQL',
  3389: 'RDP',
  4173: 'AegisSec Server',
  5000: 'HTTP Alt',
  5173: 'Vite Dev',
  5432: 'PostgreSQL',
  5900: 'VNC',
  6379: 'Redis',
  8000: 'HTTP Alt',
  8080: 'HTTP Proxy',
  8443: 'HTTPS Alt',
  9000: 'App/Sonar',
  9200: 'Elasticsearch',
  27017: 'MongoDB',
};

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.woff2': 'font/woff2',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
};

function scanPort(host, port, timeoutMs = 450) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (status) => {
      if (settled) return;
      settled = true;
      const latencyMs = Date.now() - start;
      socket.destroy();
      resolve({
        port,
        status,
        latencyMs,
        service: SERVICE_MAP[port] || 'Unknown',
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('filtered'));
    socket.once('error', (err) => {
      if (err && err.code === 'ECONNREFUSED') {
        finish('closed');
      } else {
        finish('filtered');
      }
    });

    socket.connect(port, host);
  });
}

function sendJson(res, status, payload) {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(payload));
}

function handleApi(req, res, url) {
  if (url.pathname === '/api/health') {
    sendJson(res, 200, {
      ok: true,
      version: '2.0.0',
      mode: 'live-loopback',
      service: 'aegissec-local-scanner',
      allowedHosts: Array.from(ALLOWED_LOOPBACK_HOSTS),
    });
    return true;
  }

  if (url.pathname === '/api/system') {
    sendJson(res, 200, {
      nodeVersion: process.version,
      platform: os.platform(),
      arch: os.arch(),
      uptimeSeconds: Math.round(process.uptime()),
      boundHost: '127.0.0.1',
      port: PORT,
    });
    return true;
  }

  if (url.pathname === '/api/scan') {
    const rawHost = (url.searchParams.get('host') || '127.0.0.1').trim().toLowerCase();
    if (!ALLOWED_LOOPBACK_HOSTS.has(rawHost)) {
      sendJson(res, 403, {
        error:
          'Live TCP scanning is strictly restricted to loopback hosts (127.0.0.1, localhost, ::1) for safety and authorization.',
      });
      return true;
    }

    const portsParam =
      url.searchParams.get('ports') || '22,80,443,3000,3306,4173,5173,5432,6379,8080';
    const parsedPorts = Array.from(
      new Set(
        portsParam
          .split(',')
          .map((p) => Number.parseInt(p.trim(), 10))
          .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)
      )
    ).slice(0, 64);

    if (parsedPorts.length === 0) {
      sendJson(res, 400, { error: 'Provide at least one valid TCP port between 1 and 65535.' });
      return true;
    }

    const connectHost = rawHost === 'localhost' ? '127.0.0.1' : rawHost;
    const startedAt = new Date().toISOString();

    Promise.all(parsedPorts.map((port) => scanPort(connectHost, port)))
      .then((results) => {
        results.sort((a, b) => a.port - b.port);
        sendJson(res, 200, {
          host: rawHost,
          resolvedHost: connectHost,
          startedAt,
          completedAt: new Date().toISOString(),
          mode: 'live-loopback',
          scannedCount: results.length,
          openCount: results.filter((r) => r.status === 'open').length,
          results,
        });
      })
      .catch((err) => {
        sendJson(res, 500, { error: String(err?.message || 'Scan failed') });
      });
    return true;
  }

  return false;
}

function serveStatic(req, res, url) {
  let reqPath = decodeURIComponent(url.pathname);
  if (reqPath === '/') reqPath = '/index.html';

  const safePath = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, '');
  let filePath = path.join(DIST_DIR, safePath);

  if (!filePath.startsWith(DIST_DIR)) {
    res.writeHead(403, SECURITY_HEADERS);
    res.end('Forbidden');
    return;
  }

  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, 'index.html');
  }

  if (!fs.existsSync(filePath)) {
    res.writeHead(404, SECURITY_HEADERS);
    res.end('Build not found. Run npm run build first.');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
  });
  fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  if (url.pathname.startsWith('/api/')) {
    if (handleApi(req, res, url)) return;
    sendJson(res, 404, { error: 'API route not found' });
    return;
  }
  serveStatic(req, res, url);
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`AegisSec v2.0 server listening on http://127.0.0.1:${PORT}`);
  console.log('Safe loopback TCP scan API enabled at /api/scan (127.0.0.1 / localhost / ::1 only).');
});
