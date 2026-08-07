// Profy Glitch — Automated cookie import from the user's real browser.
//
// Why this exists: Google (and by extension ChatGPT/Gemini "Continue with
// Google") refuses OAuth inside any embedded/Electron browser — the
// signin/rejected wall. The user therefore signs in with their *real* browser.
// This module reads the TARGET SITE's session cookies (chatgpt.com, google.com,
// claude.ai, …) straight out of that browser's local profile, decrypts them,
// and hands them back in the exact shape the existing `set-cookies` IPC handler
// consumes — so no manual copy-paste and no extension.
//
// It never touches Google's OAuth flow: a Google token would be useless here
// because the logged-in session lives in the third-party site's own cookies.
//
// No native dependency: SQLite is read via sql.js (pure WASM) and every cipher
// is Node's built-in `crypto`. Windows DPAPI is unwrapped by shelling out to
// PowerShell (present on every Windows box) rather than a native addon.

const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const chromeLocalStorage = require('./chrome-localstorage.cjs');

// ── Which cookie domains actually carry each provider's login session ────────
// host_key in Chrome's DB is matched by suffix against these.
const PROVIDER_DOMAINS = {
    perplexity: ['perplexity.ai'],
    chatgpt: ['chatgpt.com', 'openai.com', 'auth0.openai.com', 'auth.openai.com', 'oaistatic.com'],
    claude: ['claude.ai', 'anthropic.com'],
    // Google auth is spread across these; grab them all so the session sticks.
    gemini: ['google.com', 'gemini.google.com', 'accounts.google.com', 'googleusercontent.com', 'youtube.com'],
    deepseek: ['deepseek.com'],
    qwen: ['qwen.ai', 'aliyun.com', 'tongyi.aliyun.com', 'dashscope.aliyun.com']
};

// ── Which localStorage origins carry each provider's session ────────────────
// Cookies are not the whole story: DeepSeek's credential is a bearer token in
// localStorage['userToken'], and several providers keep useful session state
// there. Matched exactly (localStorage is partitioned per origin, not per site).
const PROVIDER_ORIGINS = {
    perplexity: ['https://www.perplexity.ai', 'https://perplexity.ai'],
    chatgpt: ['https://chatgpt.com', 'https://chat.openai.com'],
    claude: ['https://claude.ai'],
    gemini: ['https://gemini.google.com'],
    deepseek: ['https://chat.deepseek.com'],
    qwen: ['https://qwen.ai', 'https://chat.qwen.ai', 'https://tongyi.aliyun.com']
};

// ── Browser registry: where each browser keeps its profile, and the OS-keychain
//    "safe storage" service name used to derive its cookie-encryption key. ─────
function browserRegistry() {
    const home = os.homedir();
    const platform = process.platform;

    const local = process.env.LOCALAPPDATA || '';
    const roaming = process.env.APPDATA || '';

    // Base dir that contains the profile folders (Default, Profile 1, …)
    const bases = {
        linux: {
            chrome: path.join(home, '.config', 'google-chrome'),
            chromium: path.join(home, '.config', 'chromium'),
            brave: path.join(home, '.config', 'BraveSoftware', 'Brave-Browser'),
            edge: path.join(home, '.config', 'microsoft-edge'),
            opera: path.join(home, '.config', 'opera'),
            vivaldi: path.join(home, '.config', 'vivaldi')
        },
        darwin: {
            chrome: path.join(home, 'Library', 'Application Support', 'Google', 'Chrome'),
            chromium: path.join(home, 'Library', 'Application Support', 'Chromium'),
            brave: path.join(home, 'Library', 'Application Support', 'BraveSoftware', 'Brave-Browser'),
            edge: path.join(home, 'Library', 'Application Support', 'Microsoft Edge'),
            opera: path.join(home, 'Library', 'Application Support', 'com.operasoftware.Opera'),
            vivaldi: path.join(home, 'Library', 'Application Support', 'Vivaldi'),
            arc: path.join(home, 'Library', 'Application Support', 'Arc', 'User Data')
        },
        win32: {
            chrome: path.join(local, 'Google', 'Chrome', 'User Data'),
            chromium: path.join(local, 'Chromium', 'User Data'),
            brave: path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data'),
            edge: path.join(local, 'Microsoft', 'Edge', 'User Data'),
            opera: path.join(roaming, 'Opera Software', 'Opera Stable'),
            vivaldi: path.join(local, 'Vivaldi', 'User Data')
        }
    }[platform] || {};

    // macOS Keychain service names / Linux libsecret "application" attribute.
    // On Linux, Chromium-derived browsers store their key under application='chromium'.
    const safeStorage = {
        chrome: { keychain: 'Chrome Safe Storage', libsecretApp: 'chrome' },
        chromium: { keychain: 'Chromium Safe Storage', libsecretApp: 'chromium' },
        brave: { keychain: 'Brave Safe Storage', libsecretApp: 'brave' },
        edge: { keychain: 'Microsoft Edge Safe Storage', libsecretApp: 'chromium' },
        opera: { keychain: 'Opera Safe Storage', libsecretApp: 'chromium' },
        vivaldi: { keychain: 'Vivaldi Safe Storage', libsecretApp: 'vivaldi' },
        arc: { keychain: 'Arc Safe Storage', libsecretApp: 'chromium' }
    };

    const out = {};
    for (const [name, base] of Object.entries(bases)) {
        if (!base) continue;
        out[name] = { base, ...safeStorage[name] };
    }
    return out;
}

// Cookies moved from <profile>/Cookies to <profile>/Network/Cookies in modern
// Chrome — check both, newest location first.
function findCookieDb(base, profile = 'Default') {
    const candidates = [
        path.join(base, profile, 'Network', 'Cookies'),
        path.join(base, profile, 'Cookies')
    ];
    return candidates.find(p => fs.existsSync(p)) || null;
}

// Friendly profile names ("Work", "School") live in the browser's Local State
// under profile.info_cache — map a directory ("Profile 1") to its label.
function profileLabels(base) {
    try {
        const raw = JSON.parse(fs.readFileSync(path.join(base, 'Local State'), 'utf8'));
        const cache = (raw.profile && raw.profile.info_cache) || {};
        const out = {};
        for (const [dir, info] of Object.entries(cache)) {
            if (info && info.name) out[dir] = info.name;
        }
        return out;
    } catch (_) {
        return {};
    }
}

// Every profile in a browser that actually has a cookie DB. Chrome names them
// "Default", "Profile 1", "Profile 2", … (Guest/System profiles are ignored).
function listProfiles(base) {
    const labels = profileLabels(base);
    const out = [];
    let entries = [];
    try {
        entries = fs.readdirSync(base, { withFileTypes: true });
    } catch (_) {
        return out;
    }
    for (const ent of entries) {
        if (!ent.isDirectory()) continue;
        const dir = ent.name;
        if (!/^(Default|Profile \d+)$/.test(dir)) continue;
        if (!findCookieDb(base, dir)) continue;
        out.push({ dir, label: labels[dir] || (dir === 'Default' ? 'Default' : dir) });
    }
    // Stable order: Default first, then numbered profiles.
    out.sort((a, b) => (a.dir === 'Default' ? -1 : b.dir === 'Default' ? 1 : a.dir.localeCompare(b.dir)));
    return out;
}

/** Browsers installed on this machine with at least one readable cookie store. */
function listAvailableBrowsers() {
    const reg = browserRegistry();
    const found = [];
    for (const [name, info] of Object.entries(reg)) {
        if (listProfiles(info.base).length > 0) found.push(name);
    }
    return found;
}

// ── Key derivation / decryption, per platform ────────────────────────────────

// Reads the browser's "Safe Storage" password out of the login keyring by
// talking to the Secret Service over D-Bus through python3's GObject bindings
// (python3-gi ships by default on GNOME/Ubuntu). This exists because
// `secret-tool` — the obvious way to do this — comes from `libsecret-tools`,
// which is NOT installed by default, so relying on it alone silently downgraded
// every GNOME user to the 'peanuts' fallback and made v11 cookies undecryptable.
//
// A single process must both open the session and read the secret: the Secret
// Service ties the session to the D-Bus connection, so one `gdbus` call per step
// fails with NoSession. Prints the password on stdout and nothing else.
const SECRET_SERVICE_PY = `
import sys
import gi
gi.require_version('Secret', '1')
from gi.repository import Secret
service = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION, None)
items = service.search_sync(
    None, {'application': sys.argv[1]},
    Secret.SearchFlags.ALL | Secret.SearchFlags.UNLOCK | Secret.SearchFlags.LOAD_SECRETS,
    None)
for item in items:
    value = item.get_secret()
    if value and value.get_text():
        sys.stdout.write(value.get_text())
        break
`;

// Linux v11 cookies are encrypted with a key derived from a password kept in the
// OS keyring (GNOME Keyring / KWallet). v10 cookies use the fixed 'peanuts'
// password. Try the keyring first (via `secret-tool`, then D-Bus), and fall back
// to 'peanuts' — which still unlocks v10, and is the best we can do for v11
// without keyring access.
function linuxPassword(libsecretApp) {
    try {
        const out = execFileSync('secret-tool', ['lookup', 'application', libsecretApp], {
            encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000
        });
        const pw = (out || '').trim();
        if (pw) return pw;
    } catch (_) { /* secret-tool missing (not installed by default) or nothing stored */ }

    for (const python of ['python3', 'python']) {
        try {
            const out = execFileSync(python, ['-c', SECRET_SERVICE_PY, libsecretApp], {
                encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000
            });
            const pw = (out || '').trim();
            if (pw) return pw;
        } catch (_) { /* no python, no gi bindings, or keyring locked/denied */ }
    }

    return 'peanuts';
}

// macOS: the safe-storage password lives in the login Keychain.
function macPassword(keychainService) {
    const out = execFileSync('security', ['find-generic-password', '-w', '-s', keychainService], {
        encoding: 'utf8', timeout: 5000
    });
    return (out || '').trim();
}

// Windows: the AES key is stored (DPAPI-wrapped) in Local State → os_crypt.
function windowsMasterKey(base) {
    const localStatePath = path.join(base, 'Local State');
    const raw = JSON.parse(fs.readFileSync(localStatePath, 'utf8'));
    let keyBuf = Buffer.from(raw.os_crypt.encrypted_key, 'base64');
    keyBuf = keyBuf.slice(5); // strip the literal "DPAPI" prefix
    return dpapiUnprotect(keyBuf);
}

// DPAPI CryptUnprotectData via PowerShell — avoids a native addon on Windows.
function dpapiUnprotect(buf) {
    const b64 = buf.toString('base64');
    const script =
        `$ErrorActionPreference='Stop';` +
        `Add-Type -AssemblyName System.Security;` +
        `$b=[Convert]::FromBase64String('${b64}');` +
        `$p=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,'CurrentUser');` +
        `[Console]::Out.Write([Convert]::ToBase64String($p))`;
    const out = execFileSync('powershell', ['-NoProfile', '-NonInteractive', '-Command', script], {
        encoding: 'utf8', timeout: 8000
    });
    return Buffer.from(out.trim(), 'base64');
}

// Chrome (M127+) prepends a 32-byte SHA-256 of the cookie's host_key to the
// plaintext to bind cookies to their host. Strip it when present.
//
// This used to guess by counting non-printable bytes in the first 32 and
// requiring more than 4. A SHA-256 digest is random bytes, of which only ~10%
// fall in that control-char range — about 3.4 per 32 — so the guess came up
// short far more often than not, left the digest glued to the front of the
// value, and every affected cookie was then thrown out by isCleanCookieValue.
// Measured against a real profile it dropped 11 of 12 Google cookies, taking
// the whole login with them. The digest is exactly SHA-256(host_key), so
// verify it instead of guessing.
function stripDomainHash(buf, host) {
    if (buf.length <= 32) return buf;

    if (host) {
        const expected = crypto.createHash('sha256').update(host).digest();
        if (buf.subarray(0, 32).equals(expected)) return buf.subarray(32);
    }

    // No host_key to check against, or a layout we don't know: keep the value
    // as-is unless dropping 32 bytes is what turns garbage into a clean value.
    if (isCleanCookieValue(buf.toString('utf8'))) return buf;
    const stripped = buf.subarray(32);
    if (isCleanCookieValue(stripped.toString('utf8'))) return stripped;
    return buf;
}

// Decrypt one encrypted_value blob into a UTF-8 string. `host` is the cookie's
// host_key, used to recognise and strip Chrome's domain-binding hash.
function decryptValue(encrypted, ctx, host) {
    if (!encrypted || encrypted.length === 0) return '';
    const prefix = encrypted.slice(0, 3).toString('latin1');

    if (process.platform === 'win32') {
        if (prefix === 'v10' || prefix === 'v11') {
            // AES-256-GCM: [3B tag][12B nonce][ciphertext][16B auth tag]
            const nonce = encrypted.slice(3, 15);
            const tag = encrypted.slice(encrypted.length - 16);
            const ciphertext = encrypted.slice(15, encrypted.length - 16);
            const decipher = crypto.createDecipheriv('aes-256-gcm', ctx.key, nonce);
            decipher.setAuthTag(tag);
            const dec = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
            return stripDomainHash(dec, host).toString('utf8');
        }
        // Legacy Windows: the whole value is DPAPI-wrapped.
        return dpapiUnprotect(encrypted).toString('utf8');
    }

    // Linux + macOS: AES-128-CBC, IV = 16 spaces, PBKDF2(SHA-1) key.
    const ciphertext = encrypted.slice(3);
    const iv = Buffer.alloc(16, ' ');
    const decipher = crypto.createDecipheriv('aes-128-cbc', ctx.key, iv);
    decipher.setAutoPadding(false);
    let dec = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    // Remove PKCS#7 padding.
    const pad = dec[dec.length - 1];
    if (pad > 0 && pad <= 16) dec = dec.slice(0, dec.length - pad);
    return stripDomainHash(dec, host).toString('utf8');
}

// Build the per-browser decryption context (the AES key or CBC password).
function buildCryptoContext(browserInfo) {
    if (process.platform === 'win32') {
        return { key: windowsMasterKey(browserInfo.base) };
    }
    if (process.platform === 'darwin') {
        const pw = macPassword(browserInfo.keychain);
        return { key: crypto.pbkdf2Sync(pw, 'saltysalt', 1003, 16, 'sha1') };
    }
    // Linux
    const pw = linuxPassword(browserInfo.libsecretApp);
    return { key: crypto.pbkdf2Sync(pw, 'saltysalt', 1, 16, 'sha1') };
}

// ── SQLite read (sql.js / WASM) ──────────────────────────────────────────────
let _sqlPromise = null;
function loadSqlJs() {
    if (!_sqlPromise) {
        const initSqlJs = require('sql.js');
        const distDir = path.dirname(require.resolve('sql.js'));
        _sqlPromise = initSqlJs({ locateFile: f => path.join(distDir, f) });
    }
    return _sqlPromise;
}

// Chrome timestamps are microseconds since 1601-01-01; convert to Unix seconds.
const CHROME_EPOCH_OFFSET = 11644473600;
function chromeTimeToUnix(microseconds) {
    if (!microseconds) return 0;
    return Math.floor(microseconds / 1e6 - CHROME_EPOCH_OFFSET);
}

// A correctly decrypted cookie value is always printable ASCII (RFC 6265
// cookie-octets). Garbage from a wrong key is full of control bytes — this is
// how we tell a bad decryption (e.g. Linux v11 without the keyring key) apart
// from a real value, so we never inject junk into the session.
function isCleanCookieValue(str) {
    if (typeof str !== 'string' || str.length === 0) return false;
    // Allow the standard printable range plus tab; reject other control chars.
    return /^[\x20-\x7e\x09]*$/.test(str);
}

// Chrome samesite ints → Electron sameSite strings.
function mapSameSite(v) {
    if (v === 2) return 'strict';
    if (v === 1) return 'lax';
    return 'no_restriction'; // -1 unspecified / 0 none → permissive for auth cookies
}

/**
 * Read + decrypt the given provider's cookies from one browser.
 * Returns an array shaped exactly like the `set-cookies` handler expects:
 *   { name, value, domain, path, secure, httpOnly, sameSite, expirationDate }
 * Throws on unrecoverable errors (DB missing, keychain denied, …).
 */
// Core read+decrypt for one (browser, profile). Never throws on a *wrong key* —
// it reports counts so callers can distinguish "no cookies here" from "cookies
// present but undecryptable". Throws only on hard I/O errors (locked DB, etc.).
async function openAndExtract(provider, browserInfo, profile) {
    const domains = PROVIDER_DOMAINS[provider];
    const dbPath = findCookieDb(browserInfo.base, profile);
    if (!dbPath) throw new Error(`No cookie database found (${profile})`);

    // Copy the DB first — Chrome holds a lock (and a WAL) on the live file.
    const tmpPath = path.join(os.tmpdir(), `profy-cookies-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.db`);
    fs.copyFileSync(dbPath, tmpPath);
    // Bring the -wal alongside if present, so recent writes are visible.
    for (const suffix of ['-wal', '-shm']) {
        try {
            if (fs.existsSync(dbPath + suffix)) fs.copyFileSync(dbPath + suffix, tmpPath + suffix);
        } catch (_) { /* best effort */ }
    }

    let ctx;
    try {
        ctx = buildCryptoContext(browserInfo);
    } catch (e) {
        cleanup(tmpPath);
        throw new Error(`Could not access the browser's encryption key (${e.message}). On macOS/Windows you may need to allow the keychain prompt.`);
    }

    const SQL = await loadSqlJs();
    let db;
    try {
        db = new SQL.Database(fs.readFileSync(tmpPath));
    } catch (e) {
        cleanup(tmpPath);
        try { if (Buffer.isBuffer(ctx.key)) ctx.key.fill(0); } catch (_) { }
        throw new Error(`Could not read the cookie database — is the browser open? Try closing it. (${e.message})`);
    }

    const cookies = [];
    let encryptedTotal = 0;   // encrypted cookies we attempted
    let encryptedOk = 0;      // …that decrypted to a clean value
    try {
        const res = db.exec(
            'SELECT host_key, name, value, encrypted_value, path, expires_utc, ' +
            'is_secure, is_httponly, samesite, is_persistent FROM cookies'
        );
        if (res.length) {
            const cols = res[0].columns;
            const idx = Object.fromEntries(cols.map((c, i) => [c, i]));
            for (const row of res[0].values) {
                const host = row[idx.host_key] || '';
                const bare = host.startsWith('.') ? host.slice(1) : host;
                if (!domains.some(d => bare === d || bare.endsWith('.' + d))) continue;

                let value = row[idx.value] || '';
                const enc = row[idx.encrypted_value];
                if ((!value || value.length === 0) && enc && enc.length) {
                    encryptedTotal++;
                    try {
                        const decrypted = decryptValue(Buffer.from(enc), ctx, host);
                        // Reject garbage from a wrong key instead of injecting it.
                        if (!isCleanCookieValue(decrypted)) continue;
                        value = decrypted;
                        encryptedOk++;
                    } catch (e) {
                        continue;
                    }
                }
                if (!value) continue;

                const persistent = row[idx.is_persistent] === 1;
                const expUnix = persistent ? chromeTimeToUnix(row[idx.expires_utc]) : 0;

                cookies.push({
                    name: row[idx.name],
                    value,
                    domain: host,
                    path: row[idx.path] || '/',
                    secure: row[idx.is_secure] === 1,
                    httpOnly: row[idx.is_httponly] === 1,
                    sameSite: mapSameSite(row[idx.samesite]),
                    // Long expiry so imported sessions survive; the set-cookies
                    // handler bumps this to a year anyway.
                    expirationDate: expUnix > Math.floor(Date.now() / 1000)
                        ? expUnix
                        : Math.floor(Date.now() / 1000) + 365 * 24 * 60 * 60
                });
            }
        }
    } finally {
        try { db.close(); } catch (_) { }
        cleanup(tmpPath);
        // Zero the derived AES key/password material once we're done with it.
        try { if (Buffer.isBuffer(ctx.key)) ctx.key.fill(0); } catch (_) { }
    }

    return { cookies, encryptedTotal, encryptedOk };
}

async function importCookies(provider, browserName, profile = 'Default') {
    if (!PROVIDER_DOMAINS[provider]) throw new Error(`Unknown provider: ${provider}`);
    const browserInfo = browserRegistry()[browserName];
    if (!browserInfo) throw new Error(`Unknown or unavailable browser: ${browserName}`);

    const { cookies, encryptedTotal, encryptedOk } = await openAndExtract(provider, browserInfo, profile);

    // Encrypted auth cookies exist but not one decrypted → the encryption key is
    // wrong/unavailable. On Linux this is almost always v11 cookies whose key
    // lives in a locked keyring with no 'secret-tool' to read it. Surface a
    // precise, actionable error rather than a partial (login-useless) import.
    if (encryptedTotal > 0 && encryptedOk === 0) {
        if (process.platform === 'linux') {
            throw new Error(
                `Found ${encryptedTotal} encrypted ${provider} cookies but the key to ` +
                `decrypt them is locked in your system keyring. Install libsecret ` +
                `('sudo apt install libsecret-tools') and unlock your login keyring, ` +
                `or use manual Cookie Login instead.`
            );
        }
        throw new Error(
            `Found ${encryptedTotal} encrypted ${provider} cookies but none could be ` +
            `decrypted — the browser may need to grant keychain access. Approve the ` +
            `prompt and retry, or use manual Cookie Login.`
        );
    }
    if (cookies.length === 0) {
        throw new Error(
            `No ${provider} cookies found in ${browserName}. Sign in to ${provider} ` +
            `in ${browserName} first, then try again.`
        );
    }

    return cookies;
}

/**
 * Scan every installed browser × profile for the provider and report where a
 * usable login exists. Powers the "Found your ChatGPT login in Chrome · Work"
 * UI so the user never picks a browser/profile by hand.
 * Returns: [{ browser, profile, profileLabel, cookieCount, decryptable, reason }]
 * sorted usable-first.
 */
async function discoverProviderSessions(provider) {
    if (!PROVIDER_DOMAINS[provider]) return [];
    const reg = browserRegistry();
    const results = [];

    for (const [browser, info] of Object.entries(reg)) {
        for (const prof of listProfiles(info.base)) {
            try {
                const { cookies, encryptedTotal, encryptedOk } = await openAndExtract(provider, info, prof.dir);
                // localStorage counts as a session on its own: DeepSeek's token
                // lives there, so a profile with few cookies can still be a
                // perfectly good source.
                const localStorageCount = Object.keys(importLocalStorage(provider, browser, prof.dir)).length;

                const hasAny = cookies.length > 0 || encryptedTotal > 0 || localStorageCount > 0;
                if (!hasAny) continue; // provider never signed in on this profile

                const decryptable = (cookies.length > 0 && (encryptedTotal === 0 || encryptedOk > 0))
                    || localStorageCount > 0;
                results.push({
                    browser,
                    profile: prof.dir,
                    profileLabel: prof.label,
                    cookieCount: Math.max(cookies.length, encryptedTotal),
                    localStorageCount,
                    decryptable,
                    reason: decryptable ? null
                        : (process.platform === 'linux'
                            ? 'Encrypted — install libsecret & unlock keyring'
                            : 'Encrypted — allow the keychain prompt')
                });
            } catch (_) {
                // Locked/unreadable profile — skip; discovery is best-effort.
            }
        }
    }

    results.sort((a, b) => (Number(b.decryptable) - Number(a.decryptable)) || (b.cookieCount - a.cookieCount));
    return results;
}

// Shred the temp DB copy: overwrite with zeros before unlinking so decrypted
// session data doesn't linger on disk after a crash-free run.
function cleanup(tmpPath) {
    for (const suffix of ['', '-wal', '-shm']) {
        const p = tmpPath + suffix;
        try {
            if (!fs.existsSync(p)) continue;
            const size = fs.statSync(p).size;
            if (size > 0) fs.writeFileSync(p, Buffer.alloc(size, 0));
            fs.unlinkSync(p);
        } catch (_) { }
    }
}

/**
 * Read a provider's localStorage out of the real browser profile. Merges every
 * origin that provider uses into one flat map, in listed order.
 *
 * Never throws: localStorage is a supplement to the cookie import for most
 * providers, so a failure here must not take a working cookie import down with
 * it. Callers check for an empty object.
 */
function importLocalStorage(provider, browserName, profile = 'Default') {
    const origins = PROVIDER_ORIGINS[provider];
    if (!origins) return {};
    const browserInfo = browserRegistry()[browserName];
    if (!browserInfo) return {};

    try {
        const byOrigin = chromeLocalStorage.readLocalStorage(browserInfo.base, profile, origins);
        const merged = {};
        for (const origin of origins) Object.assign(merged, byOrigin[origin] || {});
        return merged;
    } catch (e) {
        console.error(`[LocalStorage Import] ${provider}/${browserName}/${profile}:`, e.message);
        return {};
    }
}

module.exports = {
    importCookies,
    importLocalStorage,
    listAvailableBrowsers,
    listProfiles,
    discoverProviderSessions,
    PROVIDER_DOMAINS,
    PROVIDER_ORIGINS
};
