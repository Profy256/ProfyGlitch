# Profy Glitch — Agent Guide

## Quick start
```bash
npm install          # install dependencies
npm start            # launch Electron app
npm run cli -- ask "hello"   # CLI without global install
npm run mcp          # run MCP server standalone
npm link             # or `sudo npm link` on macOS/Linux — makes `profy` available globally
npm run build        # build a Linux .deb (see "Building" for Windows/macOS)
```

> **If `npm start` crashes with `Cannot read properties of undefined (reading 'commandLine')`:**
> your shell has `ELECTRON_RUN_AS_NODE=1` set (some IDE/agent terminals export it).
> That makes the Electron binary run as plain Node, so `require('electron')`
> returns a path string instead of the `app` API. Launch with
> `env -u ELECTRON_RUN_AS_NODE npm start`.

## Module system
- **Root**: ESM (`"type": "module"`)
- **`electron/`**: CommonJS (`"type": "commonjs"`) — has its own `package.json`
- **`src/mcp-server-v3.js`**: ESM (uses root `"type": "module"`)
- **`cli/profyglitch-cli.cjs`**: explicitly `.cjs` (CommonJS)
- **`electron/` files**: all `.cjs` — engine scripts under `electron/providers/` are `.js` (injected into web pages via `executeJavaScript`, not `require`d)

## Architecture
- **Entrypoint**: `electron/main-v2.cjs` — Electron main process
- **Browser sessions**: `electron/browser-manager.cjs` manages BrowserViews per provider
- **Provider engines**: `electron/providers/{provider}-engine.js` — injected into each provider's page via `executeJavaScript` for native SSE streaming instead of DOM scraping
- **Provider injector**: `electron/provider-api.cjs` — loads engine scripts and injects them
- **Cookie import**: `electron/cookie-import.cjs` — reads a provider's session cookies out of the user's *real* browser (Chrome/Chromium/Brave/Edge/Opera/Vivaldi/Arc), across all profiles, decrypts them, and returns them for injection. Also does `discoverProviderSessions()` (which browser × profile is already logged in) and `importLocalStorage()`. Pure read/decrypt/discover layer.
- **localStorage import**: `electron/chrome-localstorage.cjs` — reads Chromium's localStorage out of the real browser profile. Cookies are not the whole session: **DeepSeek authenticates with a bearer token in `localStorage['userToken']`**, so cookie-only import can never sign it in. Implements snappy decompression + LevelDB SST tables (`.ldb`) + the write-ahead log (`.log`), all pure JS on `Buffer` — no native module, so nothing to rebuild per Electron ABI per platform and `electron-builder` stays intact (same reasoning as `sql.js` for cookies). Byte-identical formats on Windows/macOS/Linux, so one implementation covers all three.
- **Session Broker**: `electron/session-broker.cjs` — the orchestration layer on top of cookie import. Owns the safe login flow **snapshot → import → inject → verify → rollback**, provider-specific login verification (via `BrowserManager.isLoggedIn`), and the honest per-provider `AUTH_METHODS` capability registry. Dependency-injected (session, browserManager, applyProviderCookies). Backs the "Continue from your browser" UI.
- **REST API**: `electron/rest-api.cjs` — OpenAI-compatible on port `3210` (configurable via `PROFY_GLITCH_REST_PORT`)
- **WebSocket**: `electron/ws-server.cjs` — same port `3210`, path `/ws`
- **MCP Server**: `src/mcp-server-v3.js` — 50+ tools, communicates via IPC on port `19222`
- **CLI**: `cli/profyglitch-cli.cjs` — connects to REST API
- **SDKs**: `sdk/profyglitch.py` (Python), `sdk/profyglitch.js` (JS)

## Key details
- No test, lint, or typecheck scripts exist
- `src/enabled-providers.json` is gitignored (per-user config); `src/enabled-providers.example.json` is the template
- Electron anti-detection: Chrome UA spoof (Chromium 130), `--disable-blink-features=AutomationControlled`
- 6 providers: chatgpt, claude, gemini, perplexity, deepseek, qwen
- Static HTML UI: `electron/index-v2.html`
- App data stored in Electron's `userData` path (`settings.json`, `enabled-providers.json`)

## Auth strategy (why cookie import exists)
- Google refuses OAuth inside **any** embedded/Electron browser (`accounts.google.com/.../signin/rejected`). No UA/header spoofing gets past it. This hits "Continue with Google" on ChatGPT, Gemini, and Claude.
- **Loopback/deep-link OAuth (RFC 8252) does NOT apply here.** That pattern is for when *your* app is the OAuth client wanting *its own* Google token. Profy is a browser wrapper — the OAuth flow on chatgpt.com belongs to *OpenAI's* client, and the logged-in session is a cookie *their* backend sets. A Google token we obtained would be useless. The only artifact that creates a working session is **the target site's own cookies**.
- Therefore the login paths are: (1) **automated cookie import** (`cookie-import.cjs`) — the "no copy-paste" path; (2) manual Cookie Login (paste JSON); (3) email/password inside the webview (bypasses Google's wall entirely); (4) `shell.openExternal` to finish Google sign-in in the real browser, then import.
- **`cookie-import.cjs` decisions**: pure-JS `sql.js` (WASM) reads the cookie DB so there's **no native build** to break `electron-builder` (Electron 33 ships Node 20, so built-in `node:sqlite` isn't available); all crypto is Node's built-in `crypto`; Windows DPAPI is unwrapped via a PowerShell child process instead of a native addon. Decrypted values are validated as printable ASCII so a wrong key never injects garbage — see `CRITICAL.md`.
- Only Chromium-family browsers are supported (same cookie format + cipher). **Firefox is not** — different store; those users use manual login.
- **Linux keyring**: `v11` cookies are encrypted with a key from GNOME Keyring/KWallet. `secret-tool` is tried first, but `libsecret-tools` is *not* installed by default on Ubuntu, so `linuxPassword()` falls back to the Secret Service over D-Bus via python3 `gi.repository.Secret` (present by default on GNOME). Without that fallback the whole feature silently degrades to the `peanuts` password, which only decrypts `v10`.
- **Not every login is a cookie.** DeepSeek's is a localStorage bearer token; sync applies cookies → localStorage → reload → verify. `AUTH_METHODS` in `session-broker.cjs` is meant to be *honest* — if a provider can't be cookie-imported, say so rather than offering a button that always fails.
- **Manual paste accepts several shapes**: a bare array, EditThisCookie `{cookies:[…]}`, Cookie-Editor `{url, version, data:[…]}`, a single cookie object, and Playwright/`storageState` `{cookies, origins:[{origin, localStorage}]}` (which carries localStorage too).

## Building it on your own machine

### 1. Prerequisites (all platforms)
- **Node.js 18+** and npm — `node -v`
- **Git**

```bash
git clone <repo-url>
cd ProfyGlitch
npm install
```

`npm install` downloads the Electron binary (~180 MB); the first run is slow.
There are **no native modules to compile** — no Python/MSVC/Xcode toolchain is
needed just to build the app.

### 2. Run it from source
```bash
npm start
```
On Linux, if your shell exports `ELECTRON_RUN_AS_NODE=1` (some IDE and agent
terminals do), use `env -u ELECTRON_RUN_AS_NODE npm start` instead.

### 3. Extra prerequisites, per platform

**Linux (headless/server/CI only)** — a desktop session already has these:
```bash
sudo apt install -y xvfb libnss3 libgbm1 libasound2t64 libgtk-3-0 \
                    libxss1 libxkbcommon0 libatk-bridge2.0-0 libcups2 libdrm2
xvfb-run -a npm start
```

**Linux, "Sync from Browser"** — needs the keyring key for `v11` cookies. GNOME
works out of the box via the D-Bus fallback (python3 + `gi`). If your desktop
lacks it, or you're on KDE:
```bash
sudo apt install -y libsecret-tools   # provides secret-tool
secret-tool lookup application chrome # should print a password, not blank
```

**macOS** — the first import raises a Keychain prompt ("Chrome Safe Storage");
approve it or the cookies can't be decrypted. No extra packages.

**Windows** — DPAPI is unwrapped through PowerShell, which ships with Windows.
No extra packages.

### 4. Package an installer
`electron-builder` builds for the OS you are on; cross-building needs Docker/Wine.
```bash
npm run build            # Linux .deb (x64)      → dist/
npm run build:linux      # same, explicit
npm run build:installer  # Windows NSIS installer → dist/   (run on Windows)
```

### 5. Verify it works
```bash
curl http://localhost:3210/v1/models     # lists the enabled providers
npm run cli -- ask "hello"               # round-trip through a provider
```

`src/enabled-providers.json` is per-user and gitignored — copy
`src/enabled-providers.example.json` to it to choose which providers load.

## Ports
- `3210` — REST API + WebSocket
- `19222` — IPC between MCP server and Electron main process
