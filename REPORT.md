# Why X keeps signing the X MCP out

**Bottom line.**

- **Five sign-outs in one week, cause not proven.** In the clearest one, X refused an unexpired access token and its refresh token together. X had ended the sign-in itself; nothing had expired.
- **Why X did that is unknown.** The one trigger X documents is another sign-in on the same app. x-mcp signs in with the public client id that ships with the X plugin. X's [MCP documentation](https://docs.x.com/tools/mcp) says: "Because X keeps a single live OAuth grant per `(app, user)`, signing in from a second client with the same app revokes the first client's tokens. Use one X app per client if you connect multiple clients at once." No second sign-in has been seen, and no program that was checked holds one now. X may also end a sign-in for a reason it does not document.
- **x-mcp keeps that client id.** An X app of its own would avoid the rule, but it was ruled out: its calls would draw on usage credits. So x-mcp cannot prevent a sign-out that X's rule causes.
- **What this change does:** it closes the likeliest way x-mcp could lose a sign-in by itself, stops sessions from mistaking a live sign-in for a dead one, and leaves enough evidence to name the cause of the next sign-out.

## The five sign-outs

The log lines and times behind this table are kept outside this public repository.

| # | Since the token last worked | Error | What could have caused it |
|---|---|---|---|
| 1 | 12 h | refresh `400 invalid_request` | another sign-in, or X itself; a lost refresh is unlikely |
| 2 | 3.1 h | refresh `400 invalid_request` | another sign-in, X itself, or a lost refresh |
| 3 | 2 h | refresh `400 invalid_request` | another sign-in, X itself, or a lost refresh |
| 4 | 24 min | `401` on an access token with 32 min left, then refresh `400 invalid_request` | another sign-in, or X itself |
| 5 | 21 h | refresh `400 invalid_request` | another sign-in, X itself, or an idle limit; a lost refresh is unlikely |

In every case `invalid_request` came with "Value passed for the token was invalid."

### Causes

The first two cannot be ranked yet. One of them explains number 4. The next sign-out can tell them apart ([how](#how-to-catch-the-next-one)).

| Cause | Verdict | Why |
|---|---|---|
| Another sign-in on the same X app | **Possible, not seen** | the only trigger X documents, and it fits all five. It would leave no trace in x-mcp's logs. No program checked holds such a sign-in now |
| X ended the sign-in for a reason it does not document | **Possible, not seen** | fits all five; cannot be checked from here |
| A refresh lost because its session was ended halfway | **Possible for 2 and 3**, unlikely for 1 and 5, ruled out for 4 | in 2 and 3 a session ended after the access token had expired, so ending it in the fraction of a second a refresh takes would fit. In 4 nothing had a reason to refresh. **Fixed here** |
| X ends a sign-in that is not refreshed for about a day | **Possible only for 5** | 1 to 4 were refused 1.5 to 12 h after their last refresh, while a refresh token 13.5 h old worked |
| A click on an old Authorize tab | **Least likely**, not checked | would count as another sign-in only if X ends the old one before x-mcp gets the new token, which X does not document |
| A refresh whose reply never arrived (network, sleep) | **Ruled out for 2 to 5** | it would have been logged as `refresh.failed` with a `cause`, and there is none. Number 1 ran on code without a log |
| Two x-mcp processes spending the same refresh token | **Ruled out** | every refresh token's logged age matches an earlier logged refresh or sign-in, and refreshes run one at a time under #1's lock |

A process that renews the token on a schedule, with no session open, would not have helped with 4, and with 5 only if an idle limit exists. So there is no keep-alive.

## The fix (this PR)

- **A session that is told to exit finishes its refresh first.** An MCP client ends a session's server with a signal at any moment. If X had just replaced the refresh token, the new one was lost, and the next refresh was refused. `serve` now saves it before it exits on SIGINT, SIGTERM or SIGHUP.
  - Claude Code follows its SIGINT with SIGKILL after about 0.6 s, so a refresh slower than that can still be lost.
  - The `http` and `call` commands are not covered.
- **A sign-in saves its token under the refresh lock**, so a late reply to an older refresh cannot overwrite it.
- **A live sign-in is not taken for a dead one.** Sessions judged the running sign-in by its age, so after the computer had slept they deleted its record, started a second one and failed on its port. That happened to 2 of the 13 automatic sign-ins in the log. Now they ask its listener. A refused connection, or a reply from some other program, counts as dead; a timeout or a broken reply does not.
- **The sign-in gives up its port on request.** Another program that uses port 8787 for its own sign-in can ask with `POST /cancel`. x-mcp used to answer 404 and keep the port. A request that comes from a web page is refused.
- **A malformed request to that port no longer ends the sign-in.** It crashed the sign-in process without a result, so the next session could open another tab.
- **`events.log`** gets `refresh.start` before each refresh, so one that was lost shows up, and `signin.ok` after `x-mcp auth` too.

## How to catch the next one

X shows when an app was last approved, under [Settings, Security and account access, Apps and sessions, Connected apps](https://x.com/settings/connected_apps). Signing in again overwrites that time, so look **before** you click Authorize:

1. Find x-mcp's app there. Its approval time matches x-mcp's last sign-in, `signin.ok` in `events.log`.
2. Compare the two:

| The approval time on X | What `events.log` shows | It means |
|---|---|---|
| later than the last `signin.ok` | any | someone signed in on the same app, at that time |
| the same | `refresh.start` with no outcome before the failure | a refresh lost with its session |
| the same | an earlier `refresh.failed` with a `cause` and no `status` | a refresh whose reply never arrived |
| the same | `refresh.failed` with `age_s` above 48700 (13.5 h, the longest gap known to work) | perhaps an idle limit |
| the same | anything else | X ended the sign-in itself |

Do not press "Revoke app permissions" there: it signs x-mcp out too.

```
grep -E 'signin\.ok|refresh\.|mcp\.rejected' ~/.config/x-mcp/events.log | tail
```

### Within two days

- A quiet two days prove little: the sign-in has lasted that long before.
- If a sign-out happens, the table above says which cause it fits. Restart sessions that started before this change first: they write no `refresh.start`, so a refresh lost with one of them would look as if X ended the sign-in.
- To test X's rule on purpose, in about two minutes: sign in to X from another client that uses the X plugin, check that the approval time on X moved, then use x-mcp. `mcp.rejected status=401` followed by `refresh.failed status=400` proves the rule signs x-mcp out. If x-mcp still works, the rule is not the cause. Expect to sign x-mcp in again afterwards.

## History: the reauthorization loop (#1 and #2)

- **#1** serialized refreshes across processes. Every MCP client session runs its own `x-mcp serve`, and two of them could spend the same rotating refresh token.
- **#2** fixed the amplifier: one dead token turned into a string of sign-in tabs that could not complete. Each session ran its own browser sign-in inside the MCP handshake. Claude Code stops waiting after 30 s and kills that server, so the tab's callback listener died with it and the next session opened another tab. A click on an older tab also aborted the newest sign-in.
- Since #2 there is one sign-in per machine, in a detached process that outlives the session (`cmdSigninOwner`). A request waits at most 20 s for it (`awaitSignIn`), an unfinished sign-in blocks new tabs for 10 minutes after it ends, and a stale tab cannot abort the live one.
- **Why not a daemon?** One process owning the token would be the cleanest shape, but it adds a lifecycle to manage for something two shared files already do.
