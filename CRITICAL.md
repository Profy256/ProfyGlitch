# CRITICAL — fragile parts & failure modes

Scope: the browser-session auth path — `electron/cookie-import.cjs` (read/decrypt/
discover), `electron/session-broker.cjs` (snapshot→import→verify→rollback), the
`sync-session`/`discover-sessions` IPC in `main-v2.cjs`, and the "Continue from
your browser" UI in `index-v2.html` — plus the surrounding Google-block handling.

Severity legend: 🔴 breaks the feature · 🟠 breaks for some users · 🟡 degraded/edge.

> **Resolved since first draft** (see notes inline): #6 multi-profile scan (now
> scans all profiles), #7 verification (broker verifies login), #8 wipe-worse-off
> (snapshot + rollback), #10 plaintext backups (now `safeStorage`-encrypted +
> temp shred + key zeroing). The remaining open risks are #1–#5 and #9.

---

## 1. 🔴 Linux `v11` cookies need the keyring key we may not have
**Where:** `linuxPassword()` in `cookie-import.cjs`.
**What breaks:** Modern Chrome/Chromium on Linux encrypts cookies as `v11` with a
random key stored in GNOME Keyring / KWallet. We read it via `secret-tool`
(libsecret). If `secret-tool` is missing, the keyring is locked, or the app runs
under a different session bus than the browser, we fall back to the fixed
`peanuts` password — which is correct **only** for `v10`/basic-store setups.
Result: auth cookies decrypt to garbage.
**Current mitigation:** garbage is detected (`isCleanCookieValue`) and *rejected*,
and if every encrypted cookie fails we throw an actionable error telling the user
to install `libsecret-tools` and unlock the keyring, or use manual login. **We
never inject junk.** This is verified on the dev box (no `secret-tool` → clean
error, not a broken session).
**Real fixes to consider:**
- Bundle a libsecret binding (native dep — the thing we deliberately avoided) or
  call `libsecret` over D-Bus directly from Node to read the key without the CLI.
- Detect KWallet (KDE) as well — we currently only try libsecret.
- Ship a "install libsecret" helper / one-liner in the error toast.

## 2. 🟠 Chrome (M127+) 32-byte domain-hash prefix is stripped by heuristic
**Where:** `stripDomainHash()`.
**What breaks:** Newer Chrome prepends a 32-byte SHA-256 of the host to the
plaintext. We strip it by detecting non-printable leading bytes. The heuristic
(`> 4` control bytes in the first 32) could, in theory, mis-fire on an unusual
value and either keep 32 junk bytes or chop 32 real ones.
**Why it's usually fine:** a real cookie value is printable ASCII, so a genuine
32-byte hash (random bytes) almost always trips the detector, and a genuine value
almost never does.
**Real fixes:** key the strip off the actual Chrome version / cipher flag byte
(the new format uses a distinct scheme byte) instead of content sniffing; add a
post-strip re-validation that the result is clean ASCII (partly covered by
`isCleanCookieValue` already).

## 3. 🟠 Windows master key relies on PowerShell + DPAPI shape
**Where:** `windowsMasterKey()`, `dpapiUnprotect()`.
**What breaks (Windows only):**
- `powershell.exe` not on PATH (rare, but PowerShell-Core-only boxes call it
  `pwsh`, and locked-down/Server Core images may block it) → key retrieval fails.
- `Local State` → `os_crypt.encrypted_key` missing/renamed in a future Chrome.
- The AES-GCM layout (`[3B tag][12B nonce]…[16B auth tag]`) is assumed; if
  Google changes the `v10` container we decrypt wrong.
- **App-Bound Encryption (ABE):** Chrome 127+ is migrating cookie protection to a
  key bound to the browser executable (not just the user's DPAPI). Once a profile
  is fully on ABE, our DPAPI-only path can't get the key at all. **This is the
  biggest medium-term Windows risk.**
**Real fixes:** prefer `pwsh` then fall back to `powershell`; wrap DPAPI via a
tiny N-API/`ffi` call to avoid the shell entirely; for ABE, there is no clean
programmatic path — document manual login as the Windows fallback and watch
Chrome's rollout.

## 4. 🟠 macOS Keychain prompt / access
**Where:** `macPassword()` via `security find-generic-password`.
**What breaks:** the first read triggers a Keychain access prompt; if the user
denies it (or the app isn't signed/notarized so macOS blocks it), we get no
password and can't decrypt. PBKDF2 iteration count (`1003`) and service names
(`Chrome Safe Storage`, etc.) are also assumptions that Google/Microsoft own.
**Real fixes:** clear UI copy that a one-time Keychain prompt is expected; ensure
the packaged app is signed so the prompt is trustworthy; detect denial and route
to manual login.

## 5. 🟠 Locked cookie DB while the browser is running
**Where:** `importCookies()` copy-then-read.
**What breaks:** we copy `Cookies` (+ `-wal`/`-shm`) to temp before reading, which
handles most cases, but on some Windows/AV setups the copy itself can fail while
Chrome holds the file, or the copied `-wal` is mid-write and `sql.js` sees a
partial/newer schema.
**Current mitigation:** temp copy + best-effort WAL copy; a read failure throws a
"is the browser open? try closing it" message.
**Real fixes:** run a WAL checkpoint on the copy; retry once after a short delay;
tell the user to close the browser as the reliable path.

## 6. 🟡 Cookie DB schema / location drift — *partially resolved*
**Where:** `findCookieDb()`, the `SELECT` in `openAndExtract()`.
**Resolved:** we now scan **all** `Default` + `Profile *` dirs (`listProfiles`),
so a session in a non-default profile is found and offered.
**Still open:** column names (`host_key`, `encrypted_value`, `samesite`,
`is_persistent`, …) and the `Default/Network/Cookies` location are current-Chrome
assumptions; a schema change breaks the query.
**Real fixes:** wrap the `SELECT` in a schema probe (`PRAGMA table_info`) and
adapt column names; treat missing columns gracefully.

## 7. 🟡 Provider ⇄ domain mapping can go stale — *mitigated*
**Where:** `PROVIDER_DOMAINS` in `cookie-import.cjs`.
**What breaks:** if a provider moves auth to a new domain, we won't import the
cookie that carries the session.
**Mitigated:** the broker now **verifies login after import** (`verify()` via
`isLoggedIn`) and **rolls back** if the imported set doesn't actually log in — so a
stale mapping surfaces as a clear "did not log you in" instead of a silent
"looks successful but logged out."
**Real fixes:** keep the domain list next to the provider registry in
`browser-manager.cjs`; periodically reconcile with the auth-cookie names already
listed in `restoreCookies`.

## 8. 🟢 Wipe-before-inject leaving user worse off — *resolved*
**Where:** `SessionBroker.sync()` + `applyProviderCookies()`.
**Resolved:** the broker **snapshots** the partition's current cookies before
injecting and **rolls back** to that snapshot if post-import verification fails,
so a partial/wrong import can no longer destroy a working session. Verification
that returns `null` (no live view to inspect) intentionally keeps the import
rather than rolling back a possibly-good result.
**Residual:** rollback itself is best-effort (if re-injection throws, the snapshot
isn't restored) — acceptable, but worth a retry.

## 9. 🟡 `sql.js` WASM must be present & loadable in the packaged app
**Where:** `loadSqlJs()` + `build.asarUnpack` in `package.json`.
**What breaks:** `sql.js` resolves its `.wasm` via `locateFile`. In the packaged
app the file lives under `app.asar.unpacked/node_modules/sql.js/dist/`. If a
future `asarUnpack` change stops unpacking `node_modules`, or `require.resolve`
points inside the asar where the WASM can't be memory-mapped, import throws at
load. `node_modules/**` is currently unpacked, so this works today.
**Real fixes:** add a startup self-test that loads `sql.js` once and logs a clear
error; pin the WASM path explicitly in the build config.

## 10. 🟡 Security/privacy surface of reading browser cookies — *mitigated*
**Where:** the whole path.
**Resolved:** backups are now **`safeStorage`-encrypted** (`${provider}.enc`) when
the OS keychain is available (plaintext `.json` read for back-compat, then removed
on upgrade); the temp DB copy is **zero-overwritten then unlinked** (`cleanup`),
the temp filename now includes random bytes (not just `pid+Date.now()`), and the
derived AES key buffer is **zeroed** after use.
**Still open:** (a) a crash mid-run could still leave a temp copy (shred only runs
on the normal path); (b) decrypted tokens necessarily live in the Electron
partition on disk (that's how the session works) and, on Linux without a keyring,
`safeStorage` may be unavailable so backups fall back to plaintext.
**Real fixes:** write temp copies into a per-run `fs.mkdtemp` dir (`0700`) and add
a startup sweep that removes any orphaned `profy-cookies-*` temp files; surface a
warning when `safeStorage` is unavailable so the user knows backups are plaintext.

---

## Fastest things to harden next
1. **Linux keyring via D-Bus** (kills #1 for most Linux users) — highest impact,
   still open. Today we depend on the `secret-tool` CLI; reading the key over
   D-Bus directly would remove that dependency.
2. **Windows ABE watch** (#3) — no code fix, but decide the fallback story before
   Chrome finishes the App-Bound-Encryption rollout.
3. **Schema-probe the SELECT** (#6 residual) — future-proof against a Chrome
   column rename.
4. **Orphaned-temp sweep + `safeStorage`-unavailable warning** (#10 residual).

*Done:* post-import **verify + rollback** (#7/#8), **multi-profile discovery**
(#6), **encrypted backups + temp shred + key zeroing** (#10).
