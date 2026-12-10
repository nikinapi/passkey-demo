#!/usr/bin/env node
// Zero-dependency static server + JSONL result log for the Passkey Sandbox.
// Binds to loopback only (IPv4 and IPv6) so the page is served from a
// secure context (http://localhost) without TLS or a real domain.

import http from 'node:http';
import { readFile, appendFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(DIR, 'public');
const LOG_DIR = path.join(DIR, 'logs');
const LOG_FILE = path.join(LOG_DIR, 'runs.jsonl');
const PORT = Number(process.env.PORT ?? 8080);
const MAX_BODY = 2 * 1024 * 1024;

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('body too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function summarize(report) {
  const head = `[${report.at}] ${report.scenario}`;
  if (report.error) return `${head}  ERROR ${report.error.name}: ${report.error.message}`;
  const checks = report.checks ?? [];
  const fail = checks.filter((c) => c.ok === false);
  const pass = checks.filter((c) => c.ok === true).length;
  const prf = report.response?.clientExtensionResults?.prf?.results;
  const prfStr = prf
    ? ' prf=' + Object.entries(prf).map(([k, v]) => `${k}:${String(v).slice(0, 12)}…`).join(',')
    : '';
  const lines = [`${head}  ${pass} pass, ${fail.length} fail${prfStr}`];
  for (const f of fail) lines.push(`    ✗ ${f.name} ${f.detail ?? ''}`);
  return lines.join('\n');
}

async function handleLog(req, res) {
  try {
    const report = JSON.parse(await readBody(req));
    await mkdir(LOG_DIR, { recursive: true });
    await appendFile(LOG_FILE, JSON.stringify(report) + '\n');
    console.log(summarize(report));
    res.writeHead(204).end();
  } catch (e) {
    res.writeHead(400, { 'content-type': 'text/plain' }).end(String(e.message));
  }
}

async function handleStatic(req, res, pathname) {
  const rel = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  const file = path.join(ROOT, path.normalize(rel));
  if (!file.startsWith(ROOT + path.sep)) {
    res.writeHead(403).end();
    return;
  }
  try {
    const body = await readFile(file);
    res.writeHead(200, {
      'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream',
      'cache-control': 'no-store',
    });
    res.end(req.method === 'HEAD' ? undefined : body);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
  }
}

async function handler(req, res) {
  const { pathname } = new URL(req.url, 'http://localhost');
  if (pathname === '/api/log' && req.method === 'POST') return handleLog(req, res);
  if (req.method === 'GET' || req.method === 'HEAD') return handleStatic(req, res, pathname);
  res.writeHead(405).end();
}

// `localhost` may resolve to either 127.0.0.1 or ::1 depending on the client,
// so listen on both loopback addresses by default. HOST=0.0.0.0 is only for
// running inside a container whose port is published to the host's
// localhost; the browser must still load the page as http://localhost.
const HOSTS = process.env.HOST ? [process.env.HOST] : ['127.0.0.1', '::1'];
for (const host of HOSTS) {
  const server = http.createServer(handler);
  server.on('error', (e) => {
    if (host === '::1' && ['EADDRNOTAVAIL', 'EAFNOSUPPORT'].includes(e.code)) {
      console.warn('IPv6 loopback unavailable, serving on 127.0.0.1 only');
    } else {
      console.error(`listen ${host}:${PORT} failed:`, e.message);
      process.exit(1);
    }
  });
  server.listen(PORT, host);
}

console.log(`Passkey Sandbox on http://localhost:${PORT}  (results → ${path.relative(process.cwd(), LOG_FILE)})`);
