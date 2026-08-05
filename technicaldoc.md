# Technical Doc — "Continue from your browser" (Session Broker)

How Profy Glitch logs a user into Google-gated providers (ChatGPT, Gemini,
Claude) without cookie copy-paste, extensions, or an OAuth flow it can't own —
via a **Session Broker** that imports the session from the user's real browser
and *verifies* it before keeping it.

Related docs: `CRITICAL.md` (failure modes), `AGENTS.md` → "Auth strategy".

## 0. Component map
```
index-v2.html  ── Cookie modal: "Continue from <Browser · Profile>" buttons
      │ agentHub.discoverSessions / syncSession (preload.cjs)
      ▼
main-v2.cjs  ── IPC: discover-sessions, sync-session, (list-browsers, set-cookies)
      │         applyProviderCookies()  ← shared injection
      ▼
session-broker.cjs  ── SAFE FLOW: snapshot → import → inject → verify → rollback
      │                 AUTH_METHODS (honest per-provider capabilities)
      ├── browser-manager.cjs :: isLoggedIn()  ← provider-specific verification
      ▼
cookie-import.cjs  ── read/decrypt/discover (sql.js WASM + Node crypto)
```
Two layers, cleanly split: **cookie-import** is pure read/decrypt/discover;
**session-broker** is orchestration + verification + rollback.

---

## 1. The problem

Google returns `accounts.google.com/v3/signin/rejected` (and
`deniedsigninrejected` / `InformError`) for OAuth attempted inside **any**
embedded/Chromium-embedded/Electron browser. This is a deliberate policy check,
not a detectable-automation issue — no user-agent, client-hint, or header spoof
gets past it. It blocks "Continue with Google" on ChatGPT, Gemini, and Claude.

### Why "real desktop OAuth" (loopback / deep-link / RFC 8252) does not solve it
Those flows work when **your app is the OAuth client** and wants **your app's own**
Google token. Profy is a *browser wrapper*: the "Continue with Google" button on
chatgpt.com runs **OpenAI's** OAuth client, redirects to **OpenAI's** callback, and
the logged-in session is a cookie **OpenAI's backend** sets on `chatgpt.com`.

- We can't register `profy://` or `127.0.0.1:PORT` as a redirect URI on an OAuth
  client we don't own.
- Even if we obtained a Google token via our own loopback server, chatgpt.com /
  gemini would not accept it to mint their session.

**Conclusion:** the only artifact that produces a working session on a third-party
site is *that site's own cookies*. So we import them.

---

## 2. Solution overview

```
User signs in to the provider in their REAL browser (Chrome/Brave/Edge/Chromium)
        │
        ▼
"⚡ Sync from Browser"  (index-v2.html)
        │  agentHub.importBrowserCookies(provider, browser?)
        ▼
ipcMain 'import-browser-cookies'  (main-v2.cjs)
        │
        ├─ cookie-import.cjs :: importCookies(provider, browser)
        │      1. locate the browser's cookie DB
        │      2. copy it to temp (Chrome locks the live file)
        │      3. read rows with sql.js (WASM, no native build)
        │      4. decrypt encrypted_value with Node crypto (per-OS)
        │      5. keep only this provider's domains; validate as clean ASCII
        │      └─ returns [{name,value,domain,path,secure,httpOnly,sameSite,expirationDate}]
        │
        └─ applyProviderCookies(provider, cookies)  (shared with manual paste)
               clear partition → set cookies (long expiry) → backup → flush → reload view
        ▼
Provider view reloads already logged in.
```

Nothing in this path touches Google's OAuth flow. We read the **target site's**
cookies (chatgpt.com, google.com, claude.ai, …), never a Google token.

---

## 2b. The Session Broker (safe flow)

`session-broker.cjs` wraps the raw import in a flow that can never leave the user
worse off, and confirms the login actually worked:

```
sync(provider, {browser, profile}?):
  0. resolve source  → if unspecified, discover() and pick a *decryptable* one
  1. snapshot()      → copy the partition's CURRENT cookies (for rollback)
  2. importCookies() → read+decrypt from the real browser (throws w/ clear msg)
  3. applyProviderCookies() → clear partition, inject, reload the view
  4. verify()        → provider-specific "am I actually logged in?" check
  5. verified === false → rollback: re-inject the step-1 snapshot
     verified === true  → keep
     verified === null  → couldn't verify (no live view); KEEP (don't destroy a
                          possibly-good import on a technicality)
```

**Verification (`verify`)** reuses `BrowserManager.isLoggedIn(provider)` — the
per-provider DOM probes (e.g. ChatGPT: `#prompt-textarea` present and no
login-button; Claude: `contenteditable` present and not on `/login`). After the
reload it polls a few times (default 5 × 800 ms) to let the SPA hydrate. This is
the "verify the account, not the cookies" principle: cookies existing ≠ a valid
session.

**Discovery (`discover` → `cookieImport.discoverProviderSessions`)** scans every
installed browser × every profile, returning where the provider is already
logged in and whether those cookies are decryptable here. That powers the
"Continue from Chrome · Work" buttons — the user never picks a browser or hunts a
profile folder. Runs lazily (on modal open), only for the requested provider.

**Honest capabilities (`AUTH_METHODS`)** declares per provider which methods are
real: `cookieImport`, `embeddedLogin` (email/password in the webview — **false
for Gemini**, since Google blocks it), `browserSignIn`. There is deliberately
**no `oauth` flag** for the web providers (§1 explains why) and `apiKey` is
`false` until/unless a real API path is wired — the registry never advertises a
door that doesn't exist.

---

## 3. File-by-file

### `electron/cookie-import.cjs`
Pure read/decrypt/discover layer. Exports:
- `listAvailableBrowsers()` → browsers present on this machine.
- `listProfiles(base)` → `[{dir,label}]` per browser (friendly names from
  `Local State → profile.info_cache`).
- `importCookies(provider, browserName, profile='Default')` → decrypted cookie
  array (throws with an actionable message on failure).
- `discoverProviderSessions(provider)` → `[{browser, profile, profileLabel,
  cookieCount, decryptable, reason}]`, usable-first.
- `PROVIDER_DOMAINS` → provider → cookie host suffixes.
- Internal `openAndExtract()` is the shared copy→decrypt core (soft counts, no
  throw on wrong key) used by both import and discovery.

### `electron/session-broker.cjs` (new)
Orchestration + verification + rollback. DI-constructed with `{session,
browserManager, applyProviderCookies}`. Exports `SessionBroker` and
`AUTH_METHODS`. Methods: `discover`, `snapshot`, `verify`, `sync`,
`getAuthMethods`.

### `electron/main-v2.cjs`
- `applyProviderCookies(provider, cookies)` — **extracted** from the old
  `set-cookies` handler so manual paste, import, and rollback share one injection
  path (clear → set with 1-year expiry → backup → flush → reload).
- Backups are now **`safeStorage`-encrypted** (`${provider}.enc`) when the OS
  keychain is available, via `readBackupFile`/`writeBackupFile`; legacy plaintext
  `${provider}.json` is still read and upgraded on next write (verified: existing
  backups restore cleanly).
- `ipcMain.handle('set-cookies')` — parses/validates JSON then calls the helper.
- `ipcMain.handle('list-browsers')` — installed Chromium-family browsers.
- `ipcMain.handle('discover-sessions')` — `broker.discover()` + `AUTH_METHODS`.
- `ipcMain.handle('sync-session')` — the broker safe flow.
- `ipcMain.handle('import-browser-cookies')` — back-compat alias → `broker.sync`.
- `getSessionBroker()` lazily constructs the broker after `browserManager`.

### `electron/preload.cjs`
Adds `listBrowsers`, `importBrowserCookies`, **`discoverSessions`**, and
**`syncSession`** to the `agentHub` bridge.

### `electron/index-v2.html`
- Cookie modal renamed to **"✨ Continue from your browser"**; manual paste demoted
  below an "or paste cookies manually" divider.
- `loadDiscoveredSessions()` renders a **"Continue from &lt;Browser · Profile&gt;"**
  button per discovered login; undecryptable ones show locked with a reason.
- `doSync()` runs `syncSession`, shows "Syncing & verifying…", reports whether the
  session was **verified**, and on failure surfaces recovery options (try another
  profile / sign in with browser / paste manually) plus any rollback notice.
- The Google-block toast points at "⚡ Sync from Browser".

---

## 4. Cookie storage internals

### Locations (Chromium family)
| OS | Base | Cookie DB |
|----|------|-----------|
| Linux | `~/.config/<browser>` | `<Profile>/Network/Cookies` or `<Profile>/Cookies` |
| macOS | `~/Library/Application Support/<browser>` | same |
| Windows | `%LOCALAPPDATA%\<browser>\User Data` | same |

We read the **`Default`** profile (see `CRITICAL.md#6` for multi-profile gap).

### The DB
SQLite. Relevant `cookies` columns: `host_key, name, value, encrypted_value,
path, expires_utc, is_secure, is_httponly, samesite, is_persistent`. Modern
cookies have an empty `value` and a populated `encrypted_value`.

We read it with **`sql.js`** (SQLite compiled to WASM). Rationale: zero native
build, so `electron-builder` packaging never has to rebuild against Electron's
ABI. (Node's built-in `node:sqlite` would do, but Electron 33 ships Node 20 and
that API landed in Node 22.)

### `encrypted_value` format & decryption
First 3 bytes are a scheme tag: `v10` or `v11`.

**Linux / macOS** — AES-128-CBC, IV = 16 space bytes, key = `PBKDF2-SHA1(password,
salt="saltysalt", iters, 16)`:
- Linux: `iters=1`; password = keyring value via `secret-tool` for `v11`, else the
  fixed `"peanuts"` (correct for `v10`/basic store).
- macOS: `iters=1003`; password = `security find-generic-password -w -s "<Browser>
  Safe Storage"`.
- PKCS#7 padding removed manually (`setAutoPadding(false)`).

**Windows** — AES-256-GCM, container `[v10][12B nonce][ciphertext][16B tag]`. The
256-bit key is stored DPAPI-wrapped in `Local State → os_crypt.encrypted_key`
(base64, minus the literal `"DPAPI"` prefix); we unwrap it by shelling out to
PowerShell `ProtectedData.Unprotect` — no native addon. Legacy non-`v10` values
are whole-value DPAPI blobs.

**M127+ domain binding** — newer Chrome prepends a 32-byte SHA-256 of the host to
the plaintext. `stripDomainHash()` removes it when the leading bytes look binary.

### Correctness guard
`isCleanCookieValue()` requires the decrypted string to be printable ASCII (RFC
6265 cookie-octets). A wrong key produces control-byte garbage, which we **reject**
rather than inject. If *every* encrypted cookie fails, `importCookies` throws a
specific error (on Linux: "install libsecret / unlock keyring or use manual
login"). This is why a failed decrypt degrades to a clear message instead of a
silently broken session.

### Field mapping (→ Electron/`set-cookies` shape)
- `expires_utc` (µs since 1601-01-01) → Unix seconds via `/1e6 - 11644473600`;
  non-persistent or past → default to +1 year.
- `samesite`: `2→strict`, `1→lax`, `-1/0→no_restriction` (permissive for auth).
- `secure`/`httpOnly` from `is_secure`/`is_httponly`.

---

## 5. Provider → domain map
```
perplexity : perplexity.ai
chatgpt    : chatgpt.com, openai.com, auth0.openai.com, auth.openai.com, oaistatic.com
claude     : claude.ai, anthropic.com
gemini     : google.com, gemini.google.com, accounts.google.com, googleusercontent.com, youtube.com
deepseek   : deepseek.com
qwen       : qwen.ai, aliyun.com, tongyi.aliyun.com, dashscope.aliyun.com
```
`host_key` is matched by suffix (handles leading-dot domains). Keep this in sync
with `browser-manager.cjs` provider URLs.

---

## 6. Supported vs. not
- **Supported:** Chrome, Chromium, Brave, Edge, Opera, Vivaldi, Arc (macOS) — all
  Chromium-family, identical cookie format and cipher, one code path; all profiles
  per browser are scanned.
- **Not supported:** Firefox (different store & encryption) → manual Cookie Login.
- **Fallbacks, in order:** (1) automated import; (2) manual paste; (3)
  email/password inside the webview (bypasses Google's wall); (4) `openExternal`
  to finish Google sign-in in the real browser, then import.

---

## 7. Dependency & build notes
- Added dependency: **`sql.js`** (pure JS/WASM). No native modules.
- `package.json` `build.asarUnpack` already unpacks `node_modules/**`, so the
  `sql.js` `.wasm` is a real on-disk file in the packaged app; `loadSqlJs()`
  points `locateFile` at `dirname(require.resolve('sql.js'))`.
- All ciphers use Node's built-in `crypto`; Windows DPAPI via `child_process` →
  `powershell`. No new runtime deps beyond `sql.js`.

---

## 8. Manual tests performed
On the Linux dev box (Chrome, `v11` cookies, `secret-tool` **not** installed):
- `listAvailableBrowsers()` → `['chrome']`; `discoverProviderSessions('gemini')`
  found **3 profiles** with friendly labels (Profy / Katumba / Findmyhomeuganda),
  each correctly flagged `decryptable:false` with the keyring reason.
- Discovery for a not-logged-in provider (chatgpt) → `[]`.
- `broker.sync('gemini', {})` auto-picked the best source, attempted import,
  rejected the garbage decrypt, and returned the actionable "install libsecret /
  use manual login" error **without injecting junk and without throwing**.
- Full Electron boot (`ELECTRON_RUN_AS_NODE` unset): IPC/WS/REST came up, all
  providers initialized, and **existing plaintext cookie backups restored
  cleanly** through the new `safeStorage` read path (back-compat confirmed).

These confirm the safety guard, discovery, and back-compat. The happy path
(correct key present) uses the standard, spec-correct crypto documented above;
the verify→rollback flow then guarantees a failed import can't strand the user.

> Note: this environment sets `ELECTRON_RUN_AS_NODE=1`, which makes `electron .`
> run as plain Node (no `app`) — unset it to launch the real app.
