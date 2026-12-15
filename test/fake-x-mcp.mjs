#!/usr/bin/env node
/**
 * Test double for https://api.x.com/mcp + its OAuth token endpoint.
 *
 * Mimics the real server's observable behavior:
 *   - 401 + WWW-Authenticate when the bearer token is wrong
 *   - Mcp-Session-Id issued on initialize, required afterwards
 *   - text/event-stream responses for requests
 *   - refresh_token grant that rotates the refresh token
 *   - optional, set through POST /__config:
 *       holdRefreshUntil / holdMaxMs  hold each refresh until that many are
 *         waiting (or holdMaxMs passes), so two clients race deterministically
 *       revokeOnReuse  a spent refresh token revokes the whole token family,
 *         as OAuth servers with reuse detection do
 *       grantPerClient  keep one live grant per client id, as X documents: a
 *         sign-in with a client id revokes the tokens that id held before and
 *         leaves other client ids alone
 *       replyDelayMs  with grantPerClient, send a refresh's reply this late: X
 *         has already rotated the token, the client does not know it yet
 *
 * Usage: node test/fake-x-mcp.mjs [--port 9911]
 */

import http from 'node:http';

const port = Number(process.argv[process.argv.indexOf('--port') + 1]) || 9911;

const state = {
  access: 'access-1',
  refresh: 'refresh-1',
  sessions: new Set(),
  refreshes: 0,
  authorizes: 0,
  calls: [],
  spent: new Set(), // refresh tokens already exchanged
  reused: 0, // refresh requests that presented a spent token
  cfg: { holdRefreshUntil: 0, holdMaxMs: 0, revokeOnReuse: false, grantPerClient: false, replyDelayMs: 0 },
  codes: new Map(), // grantPerClient: authorization code -> client id
  grants: new Map(), // grantPerClient: client id -> its one live { access, refresh }
  minted: 100,
};

/** grantPerClient: a new pair for this client id, replacing the one it had. */
function mintGrant(clientId) {
  const n = ++state.minted;
  state.grants.set(clientId, { access: `access-${n}`, refresh: `refresh-${n}` });
  return state.grants.get(clientId);
}

// Refresh requests parked at the barrier; each entry releases one request.
const waiting = [];
function holdRefresh() {
  const { holdRefreshUntil, holdMaxMs } = state.cfg;
  if (!holdRefreshUntil) return Promise.resolve();
  return new Promise((resolve) => {
    waiting.push(resolve);
    const release = () => { while (waiting.length) waiting.shift()(); };
    if (waiting.length >= holdRefreshUntil) release();
    else setTimeout(release, holdMaxMs);
  });
}

const sse = (res, id, payload, extraHeaders = {}) => {
  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id, ...payload })}\n\n`);
  res.end();
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);

  let body = '';
  for await (const chunk of req) body += chunk;

  // --- test introspection -------------------------------------------------
  if (url.pathname === '/__state') {
    res.writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify({
        access: state.access, refresh: state.refresh, refreshes: state.refreshes,
        authorizes: state.authorizes, calls: state.calls, reused: state.reused,
      }));
    return;
  }
  if (url.pathname === '/__config') {
    Object.assign(state.cfg, JSON.parse(body || '{}'));
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(state.cfg));
    return;
  }

  // --- authorize endpoint: the user approves at once ------------------------
  if (url.pathname === '/i/oauth2/authorize') {
    state.authorizes += 1;
    const back = new URL(url.searchParams.get('redirect_uri'));
    let code = 'test-code';
    if (state.cfg.grantPerClient) {
      code = `test-code-${++state.minted}`;
      state.codes.set(code, url.searchParams.get('client_id'));
    }
    back.searchParams.set('code', code);
    back.searchParams.set('state', url.searchParams.get('state') || '');
    res.writeHead(302, { location: back.toString() }).end();
    return;
  }

  // --- token endpoint -----------------------------------------------------
  if (url.pathname === '/2/oauth2/token') {
    const form = new URLSearchParams(body);
    const grant = form.get('grant_type');
    if (state.cfg.grantPerClient) {
      const clientId = form.get('client_id');
      const ok = grant === 'refresh_token'
        ? state.grants.get(clientId)?.refresh === form.get('refresh_token')
        : state.codes.get(form.get('code')) === clientId;
      if (!ok) {
        res.writeHead(400, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: 'invalid_request', error_description: 'Value passed for the token was invalid.' }));
        return;
      }
      state.codes.delete(form.get('code'));
      const pair = mintGrant(clientId);
      if (grant === 'refresh_token') await new Promise((r) => setTimeout(r, state.cfg.replyDelayMs));
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        token_type: 'bearer', access_token: pair.access, refresh_token: pair.refresh, expires_in: 7200,
      }));
      return;
    }
    if (grant === 'refresh_token') {
      await holdRefresh();
      const presented = form.get('refresh_token');
      if (state.spent.has(presented)) {
        state.reused += 1;
        if (state.cfg.revokeOnReuse) {
          state.spent.add(state.refresh);
          state.access = `revoked-${state.reused}`;
          state.refresh = `revoked-${state.reused}`;
          state.spent.add(state.refresh);
        }
      }
      if (presented !== state.refresh) {
        res.writeHead(400, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: 'invalid_request', error_description: 'Value passed for the token was invalid.' }));
        return;
      }
      state.spent.add(presented);
      state.refreshes += 1;
      state.access = `access-${state.refreshes + 1}`;
      state.refresh = `refresh-${state.refreshes + 1}`; // rotation
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        token_type: 'bearer',
        access_token: state.access,
        refresh_token: state.refresh,
        expires_in: 7200,
        scope: form.get('scope') || 'users.read bookmark.read offline.access',
      }));
      return;
    }
    if (grant === 'authorization_code') {
      if (form.get('code') !== 'test-code') {
        res.writeHead(400, { 'content-type': 'application/json' })
          .end(JSON.stringify({ error: 'invalid_request', error_description: 'bad code' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
        token_type: 'bearer',
        access_token: state.access,
        refresh_token: state.refresh,
        expires_in: 7200,
        scope: form.get('scope') || 'users.read bookmark.read offline.access',
      }));
      return;
    }
    res.writeHead(400).end(JSON.stringify({ error: 'unsupported_grant_type' }));
    return;
  }

  // --- MCP endpoint -------------------------------------------------------
  if (url.pathname !== '/mcp') {
    res.writeHead(404).end();
    return;
  }

  const auth = req.headers.authorization || '';
  // A token the server knows but refuses (like X's 403 user-not-enrolled).
  if (auth === 'Bearer forbidden-token') {
    res.writeHead(403, { 'content-type': 'application/problem+json' })
      .end(JSON.stringify({ title: 'Forbidden', status: 403 }));
    return;
  }
  const live = state.cfg.grantPerClient ? [...state.grants.values()].map((g) => g.access) : [state.access];
  if (!live.some((access) => auth === `Bearer ${access}`)) {
    res.writeHead(401, {
      'content-type': 'application/problem+json',
      'www-authenticate': 'Bearer resource_metadata="https://api.x.com/.well-known/oauth-protected-resource"',
    }).end(JSON.stringify({ title: 'Unauthorized', status: 401 }));
    return;
  }

  const msg = JSON.parse(body || '{}');
  const sid = req.headers['mcp-session-id'];

  if (msg.method === 'initialize') {
    const sessionId = 'sess-abc123';
    state.sessions.add(sessionId);
    sse(res, msg.id, {
      result: {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'fake-x-mcp', version: '1.0.0' },
      },
    }, { 'mcp-session-id': sessionId });
    return;
  }

  if (!sid || !state.sessions.has(sid)) {
    res.writeHead(400, { 'content-type': 'application/json' })
      .end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32600, message: 'missing or unknown Mcp-Session-Id' } }));
    return;
  }

  if (msg.method === 'notifications/initialized') {
    res.writeHead(202).end();
    return;
  }

  if (msg.method === 'tools/list') {
    sse(res, msg.id, {
      result: {
        tools: [
          {
            name: 'get_users_bookmarks',
            description: 'Retrieves Posts bookmarked by the authenticated user.',
            inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
          },
          {
            name: 'get_users_me',
            description: 'Retrieves details of the authenticated user.',
            inputSchema: { type: 'object', properties: {} },
          },
        ],
      },
    });
    return;
  }

  if (msg.method === 'tools/call') {
    state.calls.push(msg.params);
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      jsonrpc: '2.0',
      id: msg.id,
      result: {
        content: [{ type: 'text', text: JSON.stringify({ data: [{ id: '1', text: 'bookmark one' }], meta: { result_count: 1 } }) }],
      },
    }));
    return;
  }

  res.writeHead(200, { 'content-type': 'application/json' })
    .end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: `no method ${msg.method}` } }));
});

server.listen(port, '127.0.0.1', () => {
  process.stderr.write(`fake x-mcp on http://127.0.0.1:${port} (access=${state.access})\n`);
});
