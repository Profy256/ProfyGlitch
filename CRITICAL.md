# CRITICAL — fragile parts & failure modes

Scope: the browser-session auth path — `electron/cookie-import.cjs` (read/decrypt/
discover), `electron/session-broker.cjs` (snapshot→import→verify→rollback), the
`sync-session`/`discover-sessions` IPC in `main-v2.cjs`, and the "Continue from
your browser" UI in `index-v2.html` — plus the surrounding Google-block handling.

Severity legend: 🔴 breaks the feature · 🟠 breaks for some users · 🟡 degraded/edge.

> **Resolved since first draft** (see notes inline): #1 Linux keyring (D-Bus
> fallback), #2 domain-hash strip (now exact, was a coin flip), #6 multi-profile
> scan, #7 verification, #8 wipe-worse-off, #10 plaintext backups. The remaining
> open risks are #3–#5 and #9.

---

## 1. 🟢 Linux `v11` cookies need the keyring key — *resolved*
**Where:** `linuxPassword()` in `cookie-import.cjs`.
**What broke:** Modern Chrome/Chromium on Linux encrypts cookies as `v11` with a
random key stored in GNOME Keyring / KWallet. We read it via `secret-tool`
(libsecret) — but **`libsecret-tools` is not installed by default on Ubuntu /
GNOME**, so in practice this fell through to the fixed `peanuts` password, which
is correct only for `v10`/basic-store setups. Every `v11` cookie then decrypted
to garbage and was (correctly) rejected, so *automated import never worked at all
on a stock Ubuntu desktop* — the UI just said "Encrypted — install libsecret &
unlock keyring" forever. Measured on the dev box: 54/54 Google cookies were
`v11`, 0 decryptable.
**Fix:** `linuxPassword()` now falls back to reading the Secret Service over
D-Bus via python3's GObject bindings (`gi.repository.Secret`), which *is* present
by default on GNOME. `secret-tool` is still tried first. `peanuts` remains the
last resort.
**Note for anyone re-testing this:** the Secret Service ties the session to the
D-Bus *connection*, so one `gdbus` call per step fails with `NoSession` — opening
the session and reading the secret must happen in a single process.
**Still open:** KWallet (KDE) is not tried; those users fall back to manual login.

## 2. 🟢 Chrome (M127+) 32-byte domain-hash prefix — *resolved*
**Where:** `stripDomainHash()`.
**What broke:** Newer Chrome prepends a 32-byte SHA-256 of the cookie's
`host_key` to the plaintext. We stripped it by counting non-printable bytes in
the first 32 and requiring `> 4`. **That reasoning was backwards.** A SHA-256
digest is random bytes, of which only ~10.5% fall in the control-char range —
about 3.4 per 32 — so the detector usually did *not* fire, left the digest glued
to the front of the value, and `isCleanCookieValue` then discarded the cookie as
garbage. Measured against a real profile: **it dropped 11 of 12 Google cookies**,
taking the login with them. This affected every platform and every provider, not
just Linux.
**Fix:** the prefix is *exactly* `SHA-256(host_key)` — verified against every
cookie in a real profile — so `decryptValue()` now takes the `host` and compares
the digest instead of guessing. A content-based fallback (strip only if it turns
garbage into a clean value) covers unknown layouts.
**Lesson:** "random bytes almost always look non-printable" is false for any
threshold above ~3; don't content-sniff a value you can verify.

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

## 11. 🟠 Cookies are not the whole session — localStorage carries some logins
**Where:** `chrome-localstorage.cjs`, `importLocalStorage()`, `applyProviderLocalStorage()`.
**What breaks:** Not every provider authenticates with a cookie. **DeepSeek's
credential is a bearer token in `localStorage['userToken']`** (see
`providers/deepseek-engine.js`). A cookie-only import therefore *cannot* sign
DeepSeek in, no matter how correct the cookie path is — sync injected cookies,
verification honestly reported "still signed out", and the broker rolled back,
which read to the user as an unexplained failure. Its 4 cookies are
`aws-waf-token`, `smidV2`, `.thumbcache_*` and `ds_session_id` — not one is a
credential.
**Fix:** `chrome-localstorage.cjs` reads Chromium's localStorage LevelDB
(snappy + SST tables + write-ahead log, all pure JS — no native dep, so
`electron-builder` stays intact). Sync applies cookies **then** localStorage,
reloads, then verifies. Discovery counts localStorage so a localStorage-only
session is not reported as "nothing found".
**Watch out:** the `.log` (write-ahead) file must be parsed, not just `.ldb` —
a login from minutes ago has not been compacted yet and exists *only* there.
Reading only the tables silently misses exactly the fresh sessions users sync.

## 12. 🟠 `SameSite=None` cookies are rejected unless `Secure`
**Where:** `applyProviderCookies()` / `restoreCookies()` in `main-v2.cjs`.
**What breaks:** Both paths defaulted every cookie to
`sameSite: 'no_restriction'` while `secure` came from the source cookie.
Chromium rejects that pair outright (`EXCLUDE_SAMESITE_NONE_INSECURE`) and the
cookie is never set — silently, since failures were only counted. Observed as
`Set 1 cookies for deepseek, 2 failed`.
**Fix:** `normalizeSameSite()` downgrades `no_restriction` → `lax` for
non-secure cookies instead of losing them.

## 13. 🟡 Popup OAuth can redirect *into* Google after it opens
**Where:** `setWindowOpenHandler` / `guardAuthPopup()` in `browser-manager.cjs`.
**What breaks:** The window-open handler only inspects a popup's **opening**
URL. A provider that starts its OAuth on its own domain and only then redirects
to `accounts.google.com` (Qwen does) sails past that check, and the user is
stranded on Google's "Couldn't sign you in" dead end *inside an Electron popup*
with no way forward.
**Fix:** `guardAuthPopup()` watches each popup for its whole life
(`will-navigate` / `will-redirect` / `did-navigate`) and hands any Google
sign-in to the system browser, closing the popup and notifying the UI.

---

## Fastest things to harden next
1. **Windows ABE watch** (#3) — no code fix, but decide the fallback story before
   Chrome finishes the App-Bound-Encryption rollout.
2. **KWallet (KDE) key lookup** (#1 residual) — GNOME is covered via D-Bus now;
   KDE users still fall back to manual login.
3. **Schema-probe the SELECT** (#6 residual) — future-proof against a Chrome
   column rename.
4. **Orphaned-temp sweep + `safeStorage`-unavailable warning** (#10 residual).
5. **localStorage for the other providers** (#11 residual) — only DeepSeek needs
   it to log in today, but the reader is generic and any provider could move.

*Done:* **Linux keyring over D-Bus** (#1), **exact domain-hash strip** (#2),
post-import **verify + rollback** (#7/#8), **multi-profile discovery** (#6),
**encrypted backups + temp shred + key zeroing** (#10), **localStorage import**
(#11), **SameSite normalisation** (#12), **popup OAuth guard** (#13).
