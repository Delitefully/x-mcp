#!/usr/bin/env node
/**
 * x-mcp — local MCP server that emulates X's hosted MCP endpoint
 * (https://api.x.com/mcp) for any MCP client.
 *
 * Transports:
 *   stdio            (default)      one JSON-RPC message per line on stdin/stdout
 *   streamable HTTP  (`http` cmd)   POST /mcp, JSON responses, Mcp-Session-Id
 *
 * Auth: OAuth 2.0 authorization-code + PKCE as a public client, loopback
 * callback, refresh-token rotation. Token lives in ~/.config/x-mcp/token.json
 * (0600) and is never read from another app's storage.
 *
 * Commands:
 *   auth [--scopes s1,s2] [--readonly] [--redirect URL] [--no-open]
 *   serve [--no-auto-login]    stdio proxy (default when no command given);
 *                              opens the X sign-in by itself when signed out,
 *                              one sign-in per machine (see cmdSigninOwner)
 *   http [--port 8790] [--path /mcp] [--host 127.0.0.1]
 *   tools [--json]             list tools from the live server
 *   call <tool> [json|@file]   one-shot tool call, prints the result
 *   status                     show token state
 *   logout                     delete the local token
 */

import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { spawn } from 'node:child_process';

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

const MCP_URL = process.env.X_MCP_URL || 'https://api.x.com/mcp';
const AUTHZ_ENDPOINT = process.env.X_OAUTH_AUTHORIZE_URL || 'https://x.com/i/oauth2/authorize';
const TOKEN_ENDPOINT = process.env.X_OAUTH_TOKEN_URL || 'https://api.x.com/2/oauth2/token';

// Public PKCE client shipped with the X plugin. X keeps one live grant per
// (app, user), so any other client that signs in with this id revokes x-mcp's
// tokens (see REPORT.md). Override with your own X app
// (then also override --redirect to one of that app's registered callbacks).
const CLIENT_ID = process.env.X_OAUTH_CLIENT_ID || 'NGdZYmo4VVp2T1BnRG55NlExOGQ6MTpjaQ';
const DEFAULT_REDIRECT = process.env.X_OAUTH_REDIRECT_URI || 'http://localhost:8787/callback';

const PROTOCOL_VERSION = '2025-06-18';
const CLIENT_INFO = { name: 'x-mcp', version: '0.1.0' };

// Full scope set the X plugin requests. offline.access is what yields a
// refresh token; drop write scopes with --readonly if you only want reads.
const SCOPES_FULL = [
  'tweet.read', 'tweet.write', 'users.read', 'follows.read', 'space.read',
  'mute.read', 'like.read', 'list.read', 'list.write', 'block.read',
  'block.write', 'bookmark.read', 'bookmark.write', 'dm.read', 'dm.write',
  'calls.read', 'calls.write', 'broadcast.read', 'broadcast.write',
  'media.write', 'developer.billing.write', 'developer.write', 'offline.access',
];
const SCOPES_READONLY = [
  'tweet.read', 'users.read', 'follows.read', 'like.read', 'list.read',
  'bookmark.read', 'space.read', 'mute.read', 'block.read', 'offline.access',
];

const CFG_DIR = path.join(
  process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'),
  'x-mcp',
);
const TOKEN_FILE = path.join(CFG_DIR, 'token.json');
const TOOLS_CACHE = path.join(CFG_DIR, 'tools-cache.json');
// Held by the one x-mcp process refreshing the token (see withTokenLock).
const LOCK_FILE = `${TOKEN_FILE}.lock`;
const LOCK_STALE_MS = 30_000;
// A token request gives up long before its lock could be taken as stale.
const TOKEN_TIMEOUT_MS = 15_000;

/** Seconds from an env var, or the default when unset/invalid. */
function envSeconds(name, dflt) {
  const raw = process.env[name];
  const v = raw === undefined || raw === '' ? NaN : Number(raw);
  return Number.isFinite(v) && v >= 0 ? v : dflt;
}

// How long a sign-in waits for the browser callback, and how long `serve`
// waits after an automatic sign-in ended unfinished before it may open
// another browser tab. The cooldown is machine-wide (SIGNIN_RESULT_FILE), so
// a stream of new sessions cannot become a stream of tabs.
const LOGIN_TIMEOUT_MS = envSeconds('X_MCP_LOGIN_TIMEOUT', 300) * 1000;
// X_MCP_AUTO_LOGIN_COOLDOWN and X_MCP_SIGNIN_WAIT are test hooks, deliberately undocumented.
const AUTO_LOGIN_COOLDOWN_MS = envSeconds('X_MCP_AUTO_LOGIN_COOLDOWN', 600) * 1000;
// How long a `serve` request waits for the sign-in before answering with an
// error. Stays under Claude Code's 30 s MCP connect timeout: past it, the
// client kills the server, and the session fails either way.
const SIGNIN_WAIT_MS = envSeconds('X_MCP_SIGNIN_WAIT', 20) * 1000;

// Exists while one process on this machine runs the browser sign-in; it holds
// the callback port and outlives the session that started it (see
// cmdSigninOwner). SIGNIN_RESULT_FILE records how the last sign-in ended.
const SIGNIN_FILE = `${TOKEN_FILE}.signin`;
const SIGNIN_RESULT_FILE = `${TOKEN_FILE}.signin-result`;
// The callback listener answers this path with its pid (see activeSignin).
const SIGNIN_OWNER_PATH = '/x-mcp-signin';

// Refresh and sign-in outcomes, one line each, never token values. Always on:
// without it a dead token cannot be traced back to what killed it.
const EVENTS_FILE = path.join(CFG_DIR, 'events.log');
const EVENTS_MAX_BYTES = 512 * 1024;

const AUTH_CMD = `node ${path.basename(process.argv[1] || 'x-mcp.mjs')} auth`;

const VERBOSE = !!process.env.X_MCP_VERBOSE;
const log = (...a) => {
  if (VERBOSE) process.stderr.write(`[x-mcp] ${a.join(' ')}\n`);
};

/**
 * Append one event to EVENTS_FILE: time, pid, name, then key=value pairs.
 * Callers pass only non-secret fields (statuses, OAuth error codes, ages).
 */
function logEvent(name, fields = {}) {
  const extra = Object.entries(fields)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => ` ${k}=${JSON.stringify(v)}`)
    .join('');
  log(name + extra);
  try {
    fs.mkdirSync(CFG_DIR, { recursive: true, mode: 0o700 });
    try {
      if (fs.statSync(EVENTS_FILE).size > EVENTS_MAX_BYTES) fs.renameSync(EVENTS_FILE, `${EVENTS_FILE}.1`);
    } catch {}
    fs.appendFileSync(EVENTS_FILE, `${new Date().toISOString()} pid=${process.pid} ${name}${extra}\n`, { mode: 0o600 });
  } catch {}
}

// ---------------------------------------------------------------------------
// small utils
// ---------------------------------------------------------------------------

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const sha256b64url = (s) => b64url(crypto.createHash('sha256').update(s).digest());
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fmtDuration = (ms) => (ms >= 60_000 && ms % 60_000 === 0 ? `${ms / 60_000} min` : `${ms / 1000} s`);

class AuthRequired extends Error {
  constructor(msg) {
    super(msg || 'not signed in');
    this.name = 'AuthRequired';
    this.code = -32001;
  }
}

function writeFilePrivate(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, 0o600); } catch {}
}

// ---------------------------------------------------------------------------
// token store
// ---------------------------------------------------------------------------

function loadToken() {
  try {
    return JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8'));
  } catch {
    return null;
  }
}

function saveToken(tok) {
  writeFilePrivate(TOKEN_FILE, JSON.stringify(tok, null, 2));
  log('token saved', TOKEN_FILE);
}

function clearToken() {
  try { fs.unlinkSync(TOKEN_FILE); } catch {}
}

let refreshInFlight = null;
// Set once this process holds the lock and is refreshing, not just waiting.
let refreshRunning = false;

async function postTokenForm(params) {
  const res = await fetch(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    },
    body: new URLSearchParams(params).toString(),
    signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = { raw: text }; }
  if (!res.ok || json.error) {
    const err = new Error(
      `token endpoint ${res.status}: ${json.error || 'error'}${
        json.error_description ? ` — ${json.error_description}` : ''
      }`,
    );
    err.oauth = json;
    err.status = res.status;
    throw err;
  }
  return json;
}

const isFresh = (tok) => !!(tok?.access_token && tok.expires_at && Date.now() < tok.expires_at - 60_000);

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
}

/**
 * Run fn holding an exclusive lock shared by every x-mcp process on this
 * machine. Each MCP client session starts its own x-mcp, and X rotates
 * refresh tokens: two processes refreshing with the same one means the second
 * presents a spent token, gets 400 invalid_request, and can get the whole
 * token family revoked. A lock whose holder died, or that is older than
 * LOCK_STALE_MS, is broken (token requests time out well before that).
 */
async function withTokenLock(fn) {
  fs.mkdirSync(CFG_DIR, { recursive: true, mode: 0o700 });
  const mine = JSON.stringify({ pid: process.pid, at: Date.now(), nonce: crypto.randomUUID() });
  for (;;) {
    try {
      fs.writeFileSync(LOCK_FILE, mine, { flag: 'wx', mode: 0o600 });
      break;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
    let raw = null;
    let age = 0;
    try {
      raw = fs.readFileSync(LOCK_FILE, 'utf8');
      age = Date.now() - fs.statSync(LOCK_FILE).mtimeMs;
    } catch {
      continue; // released between our tries
    }
    let holder = null;
    try { holder = JSON.parse(raw); } catch {}
    // An unparsable lock is one being written right now, unless it is old.
    const stale = age > LOCK_STALE_MS || (holder && !pidAlive(holder.pid));
    if (stale) {
      log('breaking stale refresh lock');
      try {
        if (fs.readFileSync(LOCK_FILE, 'utf8') === raw) fs.unlinkSync(LOCK_FILE);
      } catch {}
      continue;
    }
    await sleep(50);
  }
  try {
    return await fn();
  } finally {
    try {
      if (fs.readFileSync(LOCK_FILE, 'utf8') === mine) fs.unlinkSync(LOCK_FILE);
    } catch {}
  }
}

/**
 * Valid access token, refreshing when close to expiry, or when `force` (the
 * remote rejected the one we sent). Single-flight within this process, and
 * serialized across processes by withTokenLock.
 */
async function accessToken({ force = false } = {}) {
  const tok = loadToken();
  if (!tok?.access_token) {
    throw new AuthRequired(
      `not signed in — run: node ${path.basename(process.argv[1] || 'x-mcp.mjs')} auth`,
    );
  }
  if (isFresh(tok) && !force) return tok.access_token;

  if (!tok.refresh_token) {
    throw new AuthRequired('access token expired and no refresh token — run `auth` again');
  }

  if (!refreshInFlight) {
    refreshInFlight = withTokenLock(() => {
      refreshRunning = true;
      return refreshLocked(tok);
    }).finally(() => { refreshInFlight = null; refreshRunning = false; });
  }
  return refreshInFlight;
}

/** Under the token lock: adopt a token written since `seen` was read, else refresh. */
async function refreshLocked(seen) {
  const cur = loadToken();
  // Another process refreshed (or someone signed in) while we waited.
  if (cur?.access_token && cur.access_token !== seen.access_token && isFresh(cur)) {
    logEvent('refresh.adopted');
    return cur.access_token;
  }
  if (!cur?.refresh_token) {
    throw new AuthRequired('access token expired and no refresh token — run `auth` again');
  }

  // Age of the refresh token being spent, so a rejection can be placed in time.
  const issued = Date.parse(cur.obtained_at || '');
  const age_s = Number.isFinite(issued) ? Math.round((Date.now() - issued) / 1000) : undefined;
  // Written first: a process killed before the reply is saved loses the rotated
  // token, and a start with no outcome is the only trace of that.
  logEvent('refresh.start', { age_s });
  let json;
  try {
    json = await postTokenForm({
      grant_type: 'refresh_token',
      refresh_token: cur.refresh_token,
      client_id: cur.client_id || CLIENT_ID,
    });
  } catch (e) {
    logEvent('refresh.failed', {
      status: e.status, error: e.oauth?.error, description: e.oauth?.error_description,
      cause: e.status ? undefined : e.name, age_s,
    });
    // An x-mcp that predates the lock may have rotated the token meanwhile.
    const again = loadToken();
    if (again?.refresh_token && again.refresh_token !== cur.refresh_token && isFresh(again)) {
      logEvent('refresh.adopted', { after: 'failure' });
      return again.access_token;
    }
    // X rejected the refresh token (revoked, rotated elsewhere, expired):
    // that is signed out, not a transient failure.
    if (e.status >= 400 && e.status < 500) {
      throw new AuthRequired(`refresh rejected (${e.message}) — run \`auth\` again`);
    }
    throw e;
  }
  const next = {
    ...cur,
    ...json,
    // X rotates refresh tokens; keep whichever we were handed.
    refresh_token: json.refresh_token || cur.refresh_token,
    expires_at: json.expires_in ? Date.now() + json.expires_in * 1000 : cur.expires_at,
    obtained_at: new Date().toISOString(),
  };
  saveToken(next);
  logEvent('refresh.ok', { age_s, rotated: !!json.refresh_token });
  return next.access_token;
}

// ---------------------------------------------------------------------------
// MCP over streamable HTTP
// ---------------------------------------------------------------------------

function parseMcpBody(ct, text) {
  if (!text.trim()) return [];
  if (ct.includes('text/event-stream')) {
    const out = [];
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block
        .split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trimStart())
        .join('\n');
      if (!data) continue;
      try { out.push(JSON.parse(data)); } catch (e) { log('bad sse frame', e.message); }
    }
    return out;
  }
  const parsed = JSON.parse(text);
  return Array.isArray(parsed) ? parsed : [parsed];
}

/**
 * POST a JSON-RPC payload to the remote MCP endpoint.
 * Returns { messages, sessionId, status }.
 * Refreshes and retries once on 401.
 */
async function mcpPost(payload, { sessionId, protocolVersion = PROTOCOL_VERSION, retry = true } = {}) {
  const token = await accessToken();
  const headers = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': protocolVersion,
    'user-agent': `x-mcp/0.1 (+node ${process.versions.node})`,
  };
  if (sessionId) headers['mcp-session-id'] = sessionId;

  const res = await fetch(MCP_URL, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });
  log('POST', MCP_URL, '->', res.status);

  if (res.status === 401 || res.status === 403) {
    await res.text().catch(() => '');
    logEvent('mcp.rejected', { status: res.status, retry });
    if (retry) {
      // A rejected refresh here is signed out whatever the status was, so it
      // propagates untagged.
      await accessToken({ force: true });
      return mcpPost(payload, { sessionId, protocolVersion, retry: false });
    }
    // mcpStatus lets `serve` tell a rejected token (401) from a refusal a new
    // sign-in would not fix (403, e.g. user-not-enrolled).
    const e = new AuthRequired('remote rejected the token — run `auth` again');
    e.mcpStatus = res.status;
    throw e;
  }

  const ct = (res.headers.get('content-type') || '').toLowerCase();
  const text = res.status === 202 || res.status === 204 ? '' : await res.text();

  if (!res.ok) {
    let detail = text;
    try {
      const j = JSON.parse(text);
      detail = j.detail || j.title || j.error_description || text;
    } catch {}
    const err = new Error(`MCP HTTP ${res.status}: ${String(detail).slice(0, 400)}`);
    err.status = res.status;
    throw err;
  }

  return {
    messages: parseMcpBody(ct, text),
    sessionId: res.headers.get('mcp-session-id') || sessionId,
    status: res.status,
  };
}

const pickResponse = (messages, id) =>
  messages.find((m) => m && m.id === id) || messages.find((m) => m && (m.result || m.error)) || null;

/**
 * One logical request against a persistent remote session.
 */
class Remote {
  constructor() {
    this.sessionId = null;
    this.protocolVersion = PROTOCOL_VERSION;
    this.nextId = 1;
    this.initialized = false;
  }

  async initialize(clientParams = this.clientParams || {}) {
    this.clientParams = clientParams;
    const payload = {
      jsonrpc: '2.0',
      id: this.nextId++,
      method: 'initialize',
      params: {
        protocolVersion: clientParams.protocolVersion || PROTOCOL_VERSION,
        capabilities: clientParams.capabilities || {},
        clientInfo: clientParams.clientInfo || CLIENT_INFO,
      },
    };
    let out;
    try {
      out = await mcpPost(payload, { sessionId: null, protocolVersion: payload.params.protocolVersion });
    } catch (e) {
      // Some servers only accept their own advertised version.
      if (!/HTTP 4\d\d/.test(e.message)) throw e;
      out = await mcpPost(payload, { sessionId: null, protocolVersion: PROTOCOL_VERSION });
    }
    this.sessionId = out.sessionId || null;
    const resp = pickResponse(out.messages, payload.id);
    if (!resp || resp.error) {
      throw new Error(`initialize failed: ${JSON.stringify(resp?.error || out.messages).slice(0, 400)}`);
    }
    this.protocolVersion = resp.result?.protocolVersion || PROTOCOL_VERSION;
    this.initialized = true;
    log('session', this.sessionId, 'protocol', this.protocolVersion);

    await this.notify('notifications/initialized', {});
    return resp.result;
  }

  async notify(method, params) {
    await mcpPost(
      { jsonrpc: '2.0', method, params },
      { sessionId: this.sessionId, protocolVersion: this.protocolVersion },
    );
  }

  async request(method, params) {
    const id = this.nextId++;
    const out = await mcpPost(
      { jsonrpc: '2.0', id, method, params },
      { sessionId: this.sessionId, protocolVersion: this.protocolVersion },
    );
    const resp = pickResponse(out.messages, id);
    if (!resp) throw new Error(`no response to ${method}`);
    if (resp.error) {
      const err = new Error(resp.error.message || 'remote error');
      err.rpc = resp.error;
      throw err;
    }
    return resp.result;
  }

  /** Forget the remote session, e.g. after signing in again. */
  reset() {
    this.sessionId = null;
    this.initialized = false;
  }

  async ensure() {
    if (!this.initialized) await this.initialize();
    return this;
  }
}

// ---------------------------------------------------------------------------
// auth: authorization code + PKCE on a loopback redirect
// ---------------------------------------------------------------------------

/** Where the callback listener for a loopback redirect URL binds. */
const listenHost = (u) => (u.hostname === 'localhost' ? '127.0.0.1' : u.hostname);

function openBrowser(url) {
  // X_MCP_BROWSER: a program to run with the URL instead of the default browser.
  const cmd =
    process.env.X_MCP_BROWSER ? process.env.X_MCP_BROWSER
    : process.platform === 'darwin' ? 'open'
    : process.platform === 'win32' ? 'start'
    : 'xdg-open';
  try {
    const p = spawn(cmd, [url], { stdio: 'ignore', detached: true });
    p.on('error', () => {});
    p.unref();
  } catch {}
}

/**
 * Authorization code + PKCE on a loopback redirect: listen on the callback,
 * print the sign-in URL to stderr, open the browser, exchange the code and
 * save the token. Shared by `auth` and the automatic sign-in in `serve`.
 * Never writes to stdout.
 */
async function runLogin({
  redirect = DEFAULT_REDIRECT,
  scopes = SCOPES_FULL,
  open = true,
  timeoutMs = LOGIN_TIMEOUT_MS,
  onListening = () => {},
  onCode = () => {},
} = {}) {
  const u = new URL(redirect);
  if (!['localhost', '127.0.0.1', '::1'].includes(u.hostname)) {
    throw new Error(`redirect must be loopback, got ${u.hostname}`);
  }
  const port = Number(u.port || 80);
  const callbackPath = u.pathname || '/';

  const verifier = b64url(crypto.randomBytes(48));
  const challenge = sha256b64url(verifier);
  const state = b64url(crypto.randomBytes(16));

  const authUrl = new URL(AUTHZ_ENDPOINT);
  authUrl.search = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: redirect,
    scope: scopes.join(' '),
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();

  const code = await new Promise((resolve, reject) => {
    let timer;
    let settled = false;
    const server = http.createServer((req, res) => {
      let got;
      try {
        got = new URL(req.url, `http://${u.host}`);
      } catch { // e.g. a request for `//`
        res.writeHead(400, { connection: 'close' }).end('bad request');
        return;
      }
      if (got.pathname === SIGNIN_OWNER_PATH) { // asked by activeSignin
        res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' }).end(String(process.pid));
        return;
      }
      // Another program that needs this port for its own sign-in (the editor
      // with the X plugin does) asks for it like this. A web page must not: a
      // browser adds an Origin to a page's POST, and a page that points its own
      // host name here still sends that name as Host.
      if (req.method === 'POST' && got.pathname === '/cancel') {
        const loopback = ['localhost', '127.0.0.1', '[::1]'].some((h) => req.headers.host === `${h}:${port}`);
        if (req.headers.origin || req.headers['sec-fetch-site'] || !loopback) {
          res.writeHead(403, { connection: 'close' }).end('refused');
          return;
        }
        res.writeHead(200, { 'content-type': 'text/plain', 'content-length': 9, connection: 'close' }).end('cancelled');
        settle(new Error('another program asked for the callback port'));
        setTimeout(() => server.closeAllConnections?.(), 100); // after the reply is out
        return;
      }
      if (got.pathname !== callbackPath) {
        res.writeHead(404).end('not found');
        return;
      }
      const q = got.searchParams;
      const finish = (status, body) => {
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', connection: 'close' }).end(body);
      };
      // A callback for some other sign-in (an older tab, a forged request) is
      // refused without ending this one: aborting here let one stale tab kill
      // the sign-in the human was about to finish.
      if (q.get('state') !== state) {
        finish(400, '<h1>This sign-in link is out of date</h1><p>Use the newest X sign-in tab.</p>');
        logEvent('signin.stray_callback');
        return;
      }
      if (q.get('error')) {
        finish(400, `<h1>${q.get('error')}</h1><p>${q.get('error_description') || ''}</p>`);
        settle(new Error(`${q.get('error')}: ${q.get('error_description') || ''}`));
        return;
      }
      const c = q.get('code');
      if (!c) {
        finish(400, '<h1>missing code</h1>');
        settle(new Error('no authorization code in callback'));
        return;
      }
      onCode();
      finish(200, '<h1>x-mcp: authorized</h1><p>You can close this tab.</p>');
      settle(null, c);
    });
    // One exit path: stop the timer and free the callback port every time.
    function settle(err, value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.close();
      if (err) reject(err);
      else resolve(value);
    }
    server.on('error', (e) => {
      settle(e.code === 'EADDRINUSE'
        ? new Error(`port ${port} for ${redirect} is in use (another x-mcp sign-in running?)`)
        : e);
    });
    server.listen(port, listenHost(u), () => {
      process.stderr.write(
        `\nSign in to X to authorize x-mcp.\n\n  ${authUrl}\n\n` +
          `Waiting for the callback on ${redirect} …\n`,
      );
      onListening(authUrl.toString());
      if (open) openBrowser(authUrl.toString());
    });
    timer = setTimeout(() => {
      settle(new Error(`timed out waiting for the OAuth callback (${fmtDuration(timeoutMs)})`));
      server.closeAllConnections?.();
    }, timeoutMs);
    timer.unref();
  });

  const json = await postTokenForm({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirect,
    client_id: CLIENT_ID,
    code_verifier: verifier,
  });

  // Under the refresh lock: a refresh of the old token that is still running
  // would otherwise save its reply over this sign-in.
  await withTokenLock(() => saveToken({
    ...json,
    client_id: CLIENT_ID,
    redirect_uri: redirect,
    scope: json.scope || scopes.join(' '),
    expires_at: json.expires_in ? Date.now() + json.expires_in * 1000 : null,
    obtained_at: new Date().toISOString(),
  }));
}

async function cmdAuth(argv) {
  const opts = parseFlags(argv);
  const startedAt = Date.now();
  await runLogin({
    redirect: opts.redirect || DEFAULT_REDIRECT,
    scopes: opts.scopes
      ? String(opts.scopes).split(',').map((s) => s.trim()).filter(Boolean)
      : opts.readonly ? SCOPES_READONLY : SCOPES_FULL,
    open: !opts['no-open'],
  });
  // Compared with X's own approval time after a sign-out (REPORT.md).
  logEvent('signin.ok', { via: 'auth', took_s: Math.round((Date.now() - startedAt) / 1000) });

  process.stderr.write('Signed in. Verifying against the MCP endpoint …\n');
  const remote = new Remote();
  const init = await remote.initialize();
  const tools = await remote.request('tools/list', {});
  writeFilePrivate(TOOLS_CACHE, JSON.stringify(tools, null, 2));
  process.stderr.write(
    `OK — ${tools.tools?.length ?? 0} tools available ` +
      `(server ${init.serverInfo?.name || '?'} ${init.serverInfo?.version || ''}).\n`,
  );
}

// ---------------------------------------------------------------------------
// automatic sign-in for `serve`
// ---------------------------------------------------------------------------

const autoLoginOff = () => /^(0|false|off|no)$/i.test(process.env.X_MCP_AUTO_LOGIN || '');

const readJson = (file) => {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; }
};

/**
 * The sign-in a live process on this machine is running now, or null. Its age
 * says nothing (the computer may sleep meanwhile), and after a crash its pid
 * can belong to another program, so ask the listener. Only a refused
 * connection, or a reply that is not its pid, means it is gone. A timeout or a
 * broken reply does not: a machine that stalls answers late, and calling that
 * gone would delete a live sign-in's record. The owner
 * writes the record just before it starts and just after it stops listening; a
 * record that new is taken at its word.
 */
async function activeSignin() {
  const s = readJson(SIGNIN_FILE);
  if (!s || !pidAlive(s.pid)) return null;
  let url;
  try {
    if (Date.now() - fs.statSync(SIGNIN_FILE).mtimeMs < TOKEN_TIMEOUT_MS + 5_000) return s;
    const u = new URL(new URL(s.authUrl).searchParams.get('redirect_uri'));
    url = `http://${listenHost(u)}:${u.port || 80}${SIGNIN_OWNER_PATH}`;
  } catch {
    return null; // removed meanwhile, or its owner never got to listen
  }
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(2_000) });
    return (await res.text()) === String(s.pid) ? s : null;
  } catch (e) {
    return e.cause?.code === 'ECONNREFUSED' ? null : s;
  }
}

/** A token another process saved since `before` was read. */
const tokenChanged = (before, tok) =>
  !!tok?.access_token &&
  (tok.access_token !== before?.access_token || tok.refresh_token !== before?.refresh_token);

/**
 * Take SIGNIN_FILE for this process. False when another live process holds
 * it; a record left by a dead process is replaced.
 */
async function takeSigninFile(record) {
  fs.mkdirSync(CFG_DIR, { recursive: true, mode: 0o700 });
  for (let i = 0; i < 2; i++) {
    try {
      fs.writeFileSync(SIGNIN_FILE, JSON.stringify(record), { flag: 'wx', mode: 0o600 });
      return true;
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
    let raw = null;
    let age = 0;
    try {
      raw = fs.readFileSync(SIGNIN_FILE, 'utf8');
      age = Date.now() - fs.statSync(SIGNIN_FILE).mtimeMs;
    } catch { continue; }
    let holder = null;
    try { holder = JSON.parse(raw); } catch {}
    // An unparsable record is one being written right now, unless it is old.
    if ((!holder && age < 5_000) || (await activeSignin())) return false;
    try {
      if (fs.readFileSync(SIGNIN_FILE, 'utf8') === raw) fs.unlinkSync(SIGNIN_FILE);
    } catch {}
  }
  return false;
}

/**
 * `__signin`: the one browser sign-in on this machine. `serve` starts it as a
 * detached process, so the callback listener outlives the MCP session that
 * asked for it: Claude Code stops waiting for a server after 30 s and kills
 * it, and a listener inside that server died with it, leaving a tab that
 * could never complete. Exits quietly when another process already owns the
 * sign-in. The outcome goes to SIGNIN_RESULT_FILE for every `serve` to read.
 */
async function cmdSigninOwner(argv) {
  const opts = parseFlags(argv);
  const startedAt = Date.now();
  const record = { pid: process.pid, startedAt };
  if (!(await takeSigninFile(record))) return;
  let authUrl = null;
  logEvent('signin.start');
  try {
    await runLogin({
      redirect: opts.redirect || DEFAULT_REDIRECT,
      scopes: opts.scopes ? String(opts.scopes).split(',').filter(Boolean) : SCOPES_FULL,
      onListening: (url) => {
        authUrl = url;
        writeFilePrivate(SIGNIN_FILE, JSON.stringify({ ...record, authUrl }));
      },
      // The listener stops here, the token is saved a moment later.
      onCode: () => writeFilePrivate(SIGNIN_FILE, JSON.stringify({ ...record, authUrl })),
    });
    writeFilePrivate(SIGNIN_RESULT_FILE, JSON.stringify({ ok: true, startedAt, endedAt: Date.now(), authUrl }));
    logEvent('signin.ok', { took_s: Math.round((Date.now() - startedAt) / 1000) });
  } catch (e) {
    writeFilePrivate(SIGNIN_RESULT_FILE, JSON.stringify({ ok: false, startedAt, endedAt: Date.now(), authUrl, error: e.message }));
    logEvent('signin.failed', { error: e.message });
  } finally {
    try {
      if (readJson(SIGNIN_FILE)?.pid === process.pid) fs.unlinkSync(SIGNIN_FILE);
    } catch {}
  }
}

/** Start the machine-wide sign-in in a detached process (see cmdSigninOwner). */
function spawnSigninOwner(tok) {
  // Same callback and scopes as the session being replaced.
  const scopes = tok?.scope ? String(tok.scope).split(/\s+/).filter(Boolean) : SCOPES_FULL;
  const p = spawn(process.execPath, [
    process.argv[1], '__signin',
    '--redirect', tok?.redirect_uri || DEFAULT_REDIRECT,
    '--scopes', scopes.join(','),
  ], { detached: true, stdio: 'ignore' });
  p.on('error', (e) => logEvent('signin.spawn_failed', { error: e.message }));
  p.unref();
}

/**
 * Browser sign-in for `serve`, shared by every x-mcp process on the machine.
 * Starts the sign-in unless another process already runs one, then waits up
 * to SIGNIN_WAIT_MS for a new token. The sign-in keeps running after that
 * wait (and after this process exits); any later request or session picks the
 * token up from token.json. Single-flight within this process too. After a
 * sign-in ends unfinished, none starts again for AUTO_LOGIN_COOLDOWN_MS,
 * machine-wide: callers get an AuthRequired that says to run `auth`.
 */
function makeAutoLogin() {
  let inFlight = null;
  return function signIn(cause) {
    if (!inFlight) inFlight = awaitSignIn(cause).finally(() => { inFlight = null; });
    return inFlight;
  };
}

async function awaitSignIn(cause) {
  const before = loadToken();
  const since = Date.now();
  const running = await activeSignin();
  if (running) {
    logEvent('signin.join', { owner: running.pid, cause: cause.message });
  } else {
    const last = readJson(SIGNIN_RESULT_FILE);
    const ago = last ? since - last.endedAt : Infinity;
    if (last && !last.ok && ago < AUTO_LOGIN_COOLDOWN_MS) {
      const wait = Math.ceil((AUTO_LOGIN_COOLDOWN_MS - ago) / 1000);
      logEvent('signin.cooldown', { cause: cause.message, wait_s: wait });
      throw new AuthRequired(
        `${cause.message}; an automatic sign-in just ran and did not complete (${last.error}) — ` +
          `run \`${AUTH_CMD}\` in a terminal (next automatic try in ${wait} s)`,
      );
    }
    process.stderr.write(
      `\nx-mcp: signed out (${cause.message}).\n` +
        `Opening the X sign-in in your browser; set X_MCP_AUTO_LOGIN=0 to turn this off.\n`,
    );
    logEvent('signin.spawn', { cause: cause.message });
    spawnSigninOwner(before);
  }

  let shown = false;
  for (;;) {
    // Read in the reverse of the owner's write order (token, result, then the
    // record is removed), so a sign-in that finished between two polls still
    // shows its URL here.
    const cur = readJson(SIGNIN_FILE);
    const res = readJson(SIGNIN_RESULT_FILE);
    const ended = res && res.endedAt >= since ? res : null;
    const url = cur?.authUrl || ended?.authUrl;
    if (url && !shown) {
      shown = true;
      process.stderr.write(`\nSign in to X to authorize x-mcp.\n\n  ${url}\n\n`);
    }
    if (tokenChanged(before, loadToken())) {
      process.stderr.write('x-mcp: signed in, retrying.\n');
      return;
    }
    if (ended && !ended.ok) {
      process.stderr.write(`x-mcp: sign-in did not complete: ${ended.error}\n`);
      throw new AuthRequired(
        `signed out and the automatic sign-in did not complete (${ended.error}) — ` +
          `run \`${AUTH_CMD}\` in a terminal, then retry`,
      );
    }
    if (Date.now() - since >= SIGNIN_WAIT_MS) {
      throw new AuthRequired(
        `signed out (${cause.message}); the X sign-in is open in your browser — ` +
          `authorize it there and retry (x-mcp picks up the new token by itself); ` +
          `it stays open for ${fmtDuration(LOGIN_TIMEOUT_MS)}`,
      );
    }
    await sleep(100);
  }
}

// ---------------------------------------------------------------------------
// stdio proxy
// ---------------------------------------------------------------------------

async function cmdServe(argv = []) {
  const opts = parseFlags(argv);
  const autoLogin = !opts['no-auto-login'] && !autoLoginOff();
  const signIn = makeAutoLogin();
  // Signed out (no token, refresh rejected, MCP 401), and a new sign-in could fix it.
  const canSignIn = (e) => autoLogin && e instanceof AuthRequired && e.mcpStatus !== 403;

  const remote = new Remote();
  const out = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');
  const errReply = (id, e) =>
    out({
      jsonrpc: '2.0',
      id,
      error: {
        code: e.code && Number.isInteger(e.code) ? e.code : -32603,
        message: e.message || String(e),
      },
    });

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  // Serialize so responses cannot interleave and the session handshake stays ordered.
  let chain = Promise.resolve();
  const enqueue = (fn) => {
    chain = chain.then(fn).catch((e) => log('handler error', e.stack || e.message));
    return chain;
  };

  rl.on('line', (line) => {
    const text = line.trim();
    if (!text) return;

    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      out({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }

    enqueue(async () => {
      const batch = Array.isArray(msg);
      const msgs = batch ? msg : [msg];

      // Locally answered methods.
      const local = [];
      const forward = [];
      for (const m of msgs) {
        if (!m || typeof m !== 'object') continue;
        if (m.method === 'ping') local.push({ jsonrpc: '2.0', id: m.id, result: {} });
        else forward.push(m);
      }
      for (const l of local) if (l.id !== undefined) out(l);

      for (const m of forward) {
        const isNotification = m.id === undefined || m.id === null;
        const handle = async () => {
          if (!remote.initialized && m.method !== 'initialize') {
            await remote.initialize();
          }
          if (m.method === 'initialize') return remote.initialize(m.params || {});
          if (isNotification) {
            await remote.notify(m.method, m.params || {});
            return undefined;
          }
          const result = await remote.request(m.method, m.params || {});
          if (m.method === 'tools/list') {
            try { writeFilePrivate(TOOLS_CACHE, JSON.stringify(result, null, 2)); } catch {}
          }
          return result;
        };
        try {
          let result;
          try {
            result = await handle();
          } catch (e) {
            if (!canSignIn(e)) throw e;
            await signIn(e);
            remote.reset(); // the old session belonged to the old token
            result = await handle();
          }
          if (!isNotification) out({ jsonrpc: '2.0', id: m.id, result });
        } catch (e) {
          if (isNotification) {
            log('notification failed', m.method, e.message);
            continue;
          }
          errReply(m.id, e);
        }
      }
    });
  });

  rl.on('close', () => {
    chain.finally(() => process.exit(0));
  });

  // The client ends a session with a signal, maybe in the middle of a refresh.
  // X has rotated the token by then: save the new one before leaving.
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => {
      Promise.resolve(refreshRunning && refreshInFlight).catch(() => {}).finally(() => process.exit(0));
    });
  }

  process.stderr.write(`x-mcp → ${MCP_URL}\n`);
}

// ---------------------------------------------------------------------------
// streamable-HTTP transport for clients that cannot spawn stdio
// ---------------------------------------------------------------------------

async function cmdHttp(argv) {
  const opts = parseFlags(argv);
  const port = Number(opts.port || process.env.X_MCP_HTTP_PORT || 8790);
  const host = opts.host || '127.0.0.1';
  const mcpPath = opts.path || '/mcp';

  const remote = new Remote();
  const localSessions = new Map(); // our id -> true

  const readBody = (req) =>
    new Promise((resolve, reject) => {
      let buf = '';
      req.on('data', (c) => {
        buf += c;
        if (buf.length > 32 * 1024 * 1024) reject(new Error('body too large'));
      });
      req.on('end', () => resolve(buf));
      req.on('error', reject);
    });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

    if (url.pathname !== mcpPath) {
      res.writeHead(404, { 'content-type': 'application/json' })
        .end(JSON.stringify({ error: 'not found', hint: `POST ${mcpPath}` }));
      return;
    }

    if (req.method === 'GET') {
      res.writeHead(405, { 'content-type': 'application/json', allow: 'POST, DELETE' })
        .end(JSON.stringify({ error: 'server push not supported; use POST' }));
      return;
    }

    if (req.method === 'DELETE') {
      const sid = req.headers['mcp-session-id'];
      if (sid) localSessions.delete(sid);
      res.writeHead(200).end();
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405).end();
      return;
    }

    let payload;
    try {
      payload = JSON.parse(await readBody(req));
    } catch (e) {
      res.writeHead(400, { 'content-type': 'application/json' })
        .end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: e.message } }));
      return;
    }

    const batch = Array.isArray(payload);
    const msgs = batch ? payload : [payload];
    const responses = [];
    let sessionId = req.headers['mcp-session-id'] || null;
    let authFailure = false;

    try {
      for (const m of msgs) {
        if (!m || typeof m !== 'object') continue;
        if (m.method === 'ping') {
          responses.push({ jsonrpc: '2.0', id: m.id, result: {} });
          continue;
        }
        const isNotification = m.id === undefined || m.id === null;
        if (!remote.initialized && m.method !== 'initialize') await remote.initialize();

        if (m.method === 'initialize') {
          const result = await remote.initialize(m.params || {});
          sessionId = remote.sessionId || crypto.randomUUID();
          localSessions.set(sessionId, true);
          responses.push({ jsonrpc: '2.0', id: m.id, result });
          continue;
        }
        if (isNotification) {
          await remote.notify(m.method, m.params || {});
          continue;
        }
        const result = await remote.request(m.method, m.params || {});
        responses.push({ jsonrpc: '2.0', id: m.id, result });
      }
    } catch (e) {
      authFailure = e instanceof AuthRequired;
      for (const m of msgs) {
        if (m && typeof m === 'object' && m.id !== undefined && m.id !== null) {
          responses.push({
            jsonrpc: '2.0',
            id: m.id,
            error: {
              code: Number.isInteger(e.code) ? e.code : -32603,
              message: e.message || String(e),
            },
          });
        }
      }
    }

    const headers = { 'content-type': 'application/json' };
    if (sessionId) headers['mcp-session-id'] = sessionId;
    if (authFailure) {
      headers['www-authenticate'] = `Bearer resource_metadata="https://api.x.com/.well-known/oauth-protected-resource"`;
    }

    if (!responses.length) {
      res.writeHead(202, headers).end();
      return;
    }
    res.writeHead(authFailure ? 401 : 200, headers).end(JSON.stringify(batch ? responses : responses[0]));
  });

  server.listen(port, host, () => {
    process.stderr.write(`x-mcp HTTP listening on http://${host}:${port}${mcpPath}\n`);
  });
}

// ---------------------------------------------------------------------------
// introspection commands
// ---------------------------------------------------------------------------

async function cmdTools(argv) {
  const opts = parseFlags(argv);
  const remote = new Remote();
  await remote.initialize();
  const result = await remote.request('tools/list', {});
  writeFilePrivate(TOOLS_CACHE, JSON.stringify(result, null, 2));
  if (opts.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return;
  }
  for (const t of result.tools || []) {
    const first = (t.description || '').split('\n')[0].slice(0, 110);
    process.stdout.write(`${t.name.padEnd(42)} ${first}\n`);
  }
  process.stderr.write(`\n${(result.tools || []).length} tools\n`);
}

async function cmdCall(argv) {
  const [tool, rawArgs] = argv.filter((a) => !a.startsWith('--'));
  if (!tool) throw new Error('usage: x-mcp call <tool> [json|@file]');
  let args = {};
  if (rawArgs) {
    const text = rawArgs.startsWith('@') ? fs.readFileSync(rawArgs.slice(1), 'utf8') : rawArgs;
    args = JSON.parse(text);
  }
  const remote = new Remote();
  await remote.initialize();
  const result = await remote.request('tools/call', { name: tool, arguments: args });
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}

function cmdStatus() {
  const tok = loadToken();
  if (!tok) {
    process.stdout.write('not signed in\n');
    return;
  }
  const exp = tok.expires_at ? new Date(tok.expires_at).toISOString() : 'unknown';
  process.stdout.write(
    [
      `token file : ${TOKEN_FILE}`,
      `client_id  : ${tok.client_id || CLIENT_ID}`,
      `scope      : ${tok.scope || '(none)'}`,
      `expires_at : ${exp}`,
      `refresh    : ${tok.refresh_token ? 'yes' : 'no'}`,
      `endpoint   : ${MCP_URL}`,
    ].join('\n') + '\n',
  );
}

function cmdLogout() {
  clearToken();
  process.stdout.write('token removed\n');
}

// ---------------------------------------------------------------------------
// argv
// ---------------------------------------------------------------------------

function parseFlags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const key = a.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith('--')) out[key] = true;
    else { out[key] = next; i++; }
  }
  return out;
}

function usage() {
  process.stderr.write(
    `x-mcp — local MCP server for https://api.x.com/mcp\n\n` +
      `  x-mcp auth [--readonly] [--scopes a,b] [--redirect URL] [--no-open]\n` +
      `  x-mcp serve [--no-auto-login]   stdio proxy (default); signs in by itself when signed out\n` +
      `  x-mcp http [--port 8790] [--path /mcp] [--host 127.0.0.1]\n` +
      `  x-mcp tools [--json]\n` +
      `  x-mcp call <tool> [json|@file]\n` +
      `  x-mcp status | logout\n\n` +
      `env: X_OAUTH_CLIENT_ID, X_OAUTH_REDIRECT_URI, X_MCP_URL, X_MCP_VERBOSE=1,\n` +
      `     X_MCP_AUTO_LOGIN=0, X_MCP_LOGIN_TIMEOUT=<s>, X_MCP_BROWSER=<program>\n`,
  );
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case undefined:
    case 'serve':
      return cmdServe(rest);
    case 'auth':
      return cmdAuth(rest);
    case '__signin': // internal: started by `serve`, see cmdSigninOwner
      return cmdSigninOwner(rest);
    case 'http':
      return cmdHttp(rest);
    case 'tools':
      return cmdTools(rest);
    case 'call':
      return cmdCall(rest);
    case 'status':
      return cmdStatus();
    case 'logout':
      return cmdLogout();
    case '-h':
    case '--help':
    case 'help':
      usage();
      return;
    default:
      usage();
      throw new Error(`unknown command: ${cmd}`);
  }
}

main().catch((e) => {
  if (e instanceof AuthRequired) {
    process.stderr.write(`${e.message}\n`);
    process.exit(2);
  }
  process.stderr.write(`error: ${e.message}\n`);
  if (VERBOSE) process.stderr.write(`${e.stack}\n`);
  process.exit(1);
});
