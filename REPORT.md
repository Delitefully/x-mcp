# Why the X MCP keeps asking to reauthorize

**Bottom line.** Two separate problems produce "several Authorize tabs, several times a day":

1. **The amplifier (proven, fixed here).** One dead refresh token turns into a string of sign-in tabs that cannot complete. Every Claude session runs its own `x-mcp serve`, and each one runs its *own* browser sign-in inside the MCP handshake. Claude Code stops waiting after 30 s and kills that server, so the tab's callback listener dies with it. The next session opens another tab. A click on an older tab that reaches a newer listener fails the state check and aborts that sign-in too. On Dec 6 this opened 10 tabs, and only 2 completed. The token stayed dead from 12:05Z to 23:39Z.
2. **The trigger (not proven).** Something makes X reject a refresh token, `400 invalid_request "Value passed for the token was invalid."`, about once or twice a day. The logs show these rejections at the refresh token's *first* use, with no other x-mcp starting in between, so it is not the cross-process race that #1 fixed. x-mcp logged nothing about refreshes, so the stored evidence cannot say what spent or revoked the token. This PR adds an always-on `events.log` so the next occurrence can be traced.

#1 serialized concurrent refreshes. That is a real bug, but it is neither of these two.

## "Are we running a copy for every Claude session? How do they interact?"

Yes. `~/.claude.json` has one user-level server, `x`, which runs `node ~/Developer/x-mcp/x-mcp.mjs serve` over stdio. Claude Code starts one per session: HQ, every worker, and every `claude -p` run.

- `pgrep -fl x-mcp` shows **6 live `x-mcp.mjs serve` processes**: pids 7714, 16352, 64568, 53277, 21215 and 54218, started Dec 1 02:08, Dec 1 14:15, Dec 2 16:36, Dec 3 02:03, Dec 5 14:17 and Dec 6 15:39 PT. All started after the main checkout pulled #1 (reflog: `pull --ff-only` at 2026-11-30 15:39 PT), so all of them run #1's code.
- Claude Code's MCP logs (`~/Library/Caches/claude-cli-nodejs/*/mcp-logs-x/*.jsonl`) show **142 x-mcp starts from Nov 30 23:39Z to Dec 6**. Some days had 41.

The processes share only `~/.config/x-mcp/token.json`, written atomically by rename. Since #1 they also share `token.json.lock`, around the refresh only (`withTokenLock`, `x-mcp.mjs:189-227` at c2dd752). Everything else was per process:

| Shared state | Before this PR | After |
|---|---|---|
| token, refresh | `token.json`, refresh under `token.json.lock` (#1) | same |
| browser sign-in | per process: `makeAutoLogin()` single-flight lives in one process's memory (`x-mcp.mjs:628-669`) | one per machine: `token.json.signin` names the owner, others join (`x-mcp.mjs:676`, `723`, `781`) |
| callback port 8787 | first process to bind it; the rest fail with `EADDRINUSE` (`x-mcp.mjs:557-560`) | held by the detached owner only |
| cooldown after a failed sign-in | per process, in memory, 60 s (`x-mcp.mjs:86`, `630-641`) | machine-wide, `token.json.signin-result`, 10 min (`x-mcp.mjs:89`) |
| who waits for the human | the MCP handshake itself, up to 300 s (`x-mcp.mjs:84`, `746-755`) | a detached process; a request waits at most 20 s (`x-mcp.mjs:93`) |

(Line numbers without a commit are this branch; the "before" column is c2dd752.)

## Evidence: the amplifier

**The sign-in runs inside the handshake and outlasts the client's patience.** In `serve`, a signed-out `initialize` calls `signIn()` and awaits `runLogin()` (c2dd752 `x-mcp.mjs:746-755`), which waits up to `LOGIN_TIMEOUT_MS` = 300 s (`:84`). Claude Code's connect timeout is 30 s. From the MCP logs:

```
2026-12-06T05:24:32.547Z cfada05b Starting connection with timeout of 30000ms
2026-12-06T05:25:02.550Z cfada05b Connection timeout triggered after 30077ms
2026-12-06T05:25:02.552Z cfada05b Server stderr: … x-mcp: signed out (refresh rejected (token endpoint 400: invalid_request — Value passed for the token was invalid.) …). Opening the X sign-in in your browser
2026-12-06T05:25:02.556Z cfada05b Connection failed (CONNECT_TIMEOUT)
```

The same pattern (`REJECTED`, browser opened, `CONNECT_TIMEOUT` 30 s later) shows up on Dec 6 at 05:24, 06:02:18, 06:03:02, 12:05, 14:02, 16:30, 16:57 and 17:51Z: eight tabs whose session had already given up. None of these sessions logged a clean `exited`. The listener lived only as long as its process, so a click later in any of those tabs reached nothing.

**Other sessions hit the port the first one holds.** Full stderr of the instant failures on Dec 6, at 06:02:34, 06:02:47, 06:03:16 and 06:03:32:

```
x-mcp: signed out (refresh rejected (token endpoint 400: invalid_request — Value passed for the token was invalid.) — run `auth` again).
Opening the X sign-in in your browser; set X_MCP_AUTO_LOGIN=0 to turn this off.
x-mcp: sign-in did not complete: port 8787 for http://localhost:8787/callback is in use (another x-mcp sign-in running?)
```

**A stale tab aborts the live sign-in.** `runLogin` settles with `state mismatch — possible CSRF, aborted` on any callback whose `state` differs (c2dd752 `x-mcp.mjs:534-537`). With several tabs open, authorizing in any tab except the newest one reaches the newest listener and kills it.

**Per-day counts** from the MCP logs, after #1 was installed:

| UTC day | x-mcp starts | refresh rejected | tab opened, session gave up | tab opened, completed | failed at once |
|---|---|---|---|---|---|
| Dec 1 | 21 | 3 | 0 | 1 | 2 |
| Dec 2 | 28 | 0 | 0 | 0 | 0 |
| Dec 3 | 41 | 0 | 0 | 0 | 0 |
| Dec 4 | 12 | 0 | 0 | 0 | 0 |
| Dec 5 | 18 | 2 | 0 | 2 | 0 |
| Dec 6 | 21 | 14 | 8 | 2 | 4 |

Sign-ins only completed when the human clicked within the handshake: 4.4 s, 4.3 s, 23.9 s, 8.5 s and 5.6 s on Dec 1 09:03, Dec 5 08:31, Dec 5 10:40, Dec 6 08:50 and Dec 6 23:39Z. The current `token.json` (`obtained_at` 2026-12-06T23:39:32.8Z) is the last of these.

**Reproduced in a test** (`test/run-tests.mjs`, "sessions that give up mid-sign-in"):

1. Session A finds the token dead, opens a tab, and is killed after 1.2 s.
2. Session B starts.
3. A stale callback arrives.
4. The "human" clicks A's tab at 2.5 s.

On c2dd752 + the test (commit 0b04251):

```
sessions that give up mid-sign-in
  FAIL give-up: one browser tab for both sessions: 2 == 1
  FAIL give-up: the sign-in completed after its session was killed: 'bogus-e' == 'refresh-3'
  FAIL give-up: next session connects without a sign-in: 1 == 0
  ok   give-up: callback port released
```

That is two tabs and nothing saved, and then the next session opens a third. The same test passes after the fix.

## Evidence: the trigger, and why #1 didn't stop it

#1 fixed one cause of `400 invalid_request`: two processes refreshing the same rotating refresh token at once. Its lock works; the race test passes. But the rejections after #1 do not look like a race. No x tool was called in any Claude transcript since Dec 1 (`grep '"name":"mcp__x__'` over `~/.claude/projects/**/*.jsonl` finds no files). The pre-#1 code has no background refresh either (`git show 4250d56:x-mcp.mjs`). So the only refreshes are at session start, and every session start is in the MCP logs. Reconstructing the chain:

- **Dec 5 08:31Z:** a sign-in issued a fresh pair. The next x-mcp start was at **10:39:38Z**, 2 h 8 min later, after the access token expired. Its refresh was rejected. That refresh token had never been presented by any logged process.
- **Dec 6 01:14Z:** a session start refreshed (connect took 912 ms against a ~400 ms baseline). The next x-mcp start, at **05:24:32Z**, was rejected. No x-mcp started in between.
- **Dec 6 12:05Z:** rejected only about 25 min after a refresh at 11:40:48Z. That refresh is inferred from a 1296 ms connect. A refresh while the access token is still fresh only happens via the forced path after the endpoint returns 401/403 (c2dd752 `x-mcp.mjs:346-351`). So X also refused a 25-minute-old access token: the whole grant was gone.

No lock can prevent a refresh token from being rejected the first time anyone presents it. Whatever spends or revokes it acts outside x-mcp's refresh path.

What X documents (https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/authorization-code):

- "By default, the access token you create through the Authorization Code Flow with PKCE will only stay valid for two hours unless you've used the `offline.access` scope."
- "If the scope `offline.access` is applied an OAuth 2.0 refresh token will be issued."

The stored token's scope includes `offline.access`, and it has a refresh token (checked with `node`, values redacted). X documents nothing about rotation, reuse detection, refresh-token lifetime, or whether a new authorization revokes earlier grants. The same holds for https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/user-access-token. The FAQ (https://docs.x.com/fundamentals/authentication/faq) only says to expect that a token may become invalid at any time and to re-authorize.

Candidates the stored evidence cannot separate:

1. **A new grant from a stale tab.** Until now, every dead-token episode left tabs open for hours whose listener was gone. Clicking "Authorize" on one creates a new grant at X even though the code never reaches x-mcp. If X keeps one grant per user and app, which is undocumented, that click revokes the token x-mcp is using. The loop then feeds itself. Aside's browsing history could confirm this by matching callback visits to the rejection times, but Context Awareness is off, and I did not read the browser's history database directly.
2. **Another holder of the same client id.** x-mcp uses the X plugin's public client `NGdZYmo4…MTpjaQ`, and Cursor's X plugin is installed with the same client id and the same `http://localhost:8787/callback`. The id and callback are in `~/Library/Application Support/Cursor/User/globalStorage/mcp-oauth-attempts/`. Cursor's only X log, `logs/20261202T182842/mcp-server-plugin-x-x.log`, ends in `MCP OAuth needsAuth`, so it is not signed in today. It would compete for the grant and the port if it were.
3. **A refresh response lost after X rotated the token.** A network drop or machine sleep mid-request leaves a spent refresh token in `token.json`. No log shows a refresh near the death times, which makes this less likely.

## The fix (this PR)

- **One machine-wide sign-in that outlives the session** (`cmdSigninOwner`, `x-mcp.mjs:723`). When the token is dead, `serve` starts a detached `x-mcp.mjs __signin`. It takes `token.json.signin` exclusively, holds port 8787, opens the one tab, saves the token, and writes the outcome to `token.json.signin-result`. Any other `serve` that finds the token dead joins it (`signin.join`) instead of opening a tab.
- **Never block the handshake past Claude Code's patience** (`awaitSignIn`, `x-mcp.mjs:781`). A request waits at most 20 s, then fails with "the X sign-in is open in your browser — authorize it there and retry". The sign-in keeps running, and the next request or session uses the new token.
- **Machine-wide cooldown**, 10 min after an unfinished sign-in: a stream of new sessions can no longer become a stream of tabs.
- **A stale tab cannot abort the live sign-in.** A callback with a foreign `state` gets a 400 page saying to use the newest tab, and the sign-in keeps waiting (`x-mcp.mjs:580`).
- **`~/.config/x-mcp/events.log`**, always on, capped at 512 KB plus one rotated file. It records `refresh.ok` / `refresh.failed` (status, OAuth error, refresh-token age), `refresh.adopted`, `mcp.rejected` (401/403) and `signin.start|ok|failed|join|cooldown|spawn|stray_callback`, with pid. It never records token values; a test checks this.

**Why not a daemon or token broker?** One long-lived process owning the token, with sessions talking to it over a socket, is the cleanest shape. But it adds a lifecycle to manage (launchd, restarts, version skew with sessions already running) to fix something two shared files already fix. Refresh is already serialized by #1's lock, and sign-in now has one owner. If `events.log` later shows refresh losses, a broker is the next step.

## What to do

- **Restart sessions after merging.** The 6 running processes keep the old code until their Claude sessions restart (Node loads the file at start), and until then they still open their own tabs.
- **Close stale "Authorize app / X" tabs instead of clicking them.** A click there can create a grant x-mcp never receives (candidate 1).
- **When it next asks for authorization, send `~/.config/x-mcp/events.log`.** The `refresh.failed` line with `age_s`, and what came just before it, separates the candidates above.
- **Don't sign in to the X plugin in Cursor while x-mcp is in use.** It shares the client id and callback port.
- No fresh sign-in is needed for the fix itself; the current token (`obtained_at` 23:39Z Dec 6) is valid.
