// Profy Glitch — Session Broker.
//
// One component that owns the *safe* login flow for every provider, so no
// provider reimplements it and the user can never end up worse off than before:
//
//     snapshot current session  →  import from real browser  →  inject
//        →  reload  →  VERIFY the account is actually logged in
//        →  success ? keep : ROLL BACK to the snapshot
//
// The broker is dependency-injected (session module, browser manager, and the
// shared cookie-injection function) so it stays testable and doesn't reach into
// Electron globals itself. cookie-import.cjs is the read/decrypt/discover layer;
// the broker is the orchestration + verification layer on top.

const cookieImport = require('./cookie-import.cjs');

// Honest per-provider auth capabilities. Drives which options the UI offers.
// NOTE: there is deliberately no `oauth` flag for the web providers — the web
// chat session cannot be obtained via a native OAuth flow we don't own (see
// technicaldoc.md §1). `apiKey` is declared but not yet wired; kept false so the
// registry never advertises a path that doesn't exist.
const AUTH_METHODS = {
    perplexity: { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false },
    chatgpt:    { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false },
    claude:     { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false },
    // Google blocks in-app sign-in, so no embedded email/password for Gemini.
    gemini:     { cookieImport: true, embeddedLogin: false, browserSignIn: true, apiKey: false },
    // DeepSeek authenticates with a bearer token kept in localStorage rather
    // than a cookie. Import covers that too now (chrome-localstorage.cjs), so
    // the session does transfer — but cookies alone would never have done it.
    deepseek:   { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false },
    qwen:       { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false }
};

class SessionBroker {
    /**
     * @param {object} deps
     * @param {import('electron').Session} deps.session  Electron `session` module
     * @param {object} deps.browserManager  BrowserManager instance
     * @param {(provider:string, cookies:Array)=>Promise<object>} deps.applyProviderCookies
     */
    constructor({ session, browserManager, applyProviderCookies, applyProviderLocalStorage }) {
        this.session = session;
        this.browserManager = browserManager;
        this.applyProviderCookies = applyProviderCookies;
        // Optional: providers whose credential lives in localStorage (DeepSeek)
        // cannot be signed in by cookies alone.
        this.applyProviderLocalStorage = applyProviderLocalStorage || (async () => 0);
    }

    getAuthMethods(provider) {
        return AUTH_METHODS[provider] || { cookieImport: true, embeddedLogin: true, browserSignIn: true, apiKey: false };
    }

    /** Where a usable login for this provider already exists (browser × profile). */
    async discover(provider) {
        return cookieImport.discoverProviderSessions(provider);
    }

    /** Snapshot the provider partition's current cookies so we can roll back. */
    async snapshot(provider) {
        const config = this.browserManager.providers[provider];
        if (!config) return [];
        const ses = this.session.fromPartition(config.partition, { cache: true });
        const all = await ses.cookies.get({});
        return all.map(c => ({
            name: c.name,
            value: c.value,
            domain: c.domain,
            path: c.path,
            secure: c.secure,
            httpOnly: c.httpOnly,
            sameSite: c.sameSite || 'no_restriction',
            expirationDate: c.expirationDate
        }));
    }

    /**
     * Provider-specific login verification — checks the *account*, not just that
     * cookies exist. Reuses BrowserManager.isLoggedIn (per-provider DOM probes).
     * Returns true/false, or null when it can't tell (no live view to inspect).
     */
    async verify(provider, { attempts = 5, delayMs = 800 } = {}) {
        const wc = this.browserManager.getWebContents(provider);
        if (!wc) return null; // no view open → cannot verify without disrupting

        for (let i = 0; i < attempts; i++) {
            // Give the SPA time to hydrate after the reload before each probe.
            await new Promise(r => setTimeout(r, delayMs));
            try {
                if (await this.browserManager.isLoggedIn(provider)) return true;
            } catch (_) { /* view may be mid-navigation; retry */ }
        }
        return false;
    }

    /**
     * The full safe sync. Imports the provider's session from the given browser/
     * profile (auto-picked from discovery when omitted), verifies it, and rolls
     * back to the prior session if verification fails.
     * @returns {Promise<{success:boolean, verified:boolean|null, browser?:string,
     *   profile?:string, profileLabel?:string, setCount?:number, rolledBack?:boolean, error?:string}>}
     */
    async sync(provider, { browser, profile } = {}) {
        if (!this.browserManager.providers[provider]) {
            return { success: false, error: 'Unknown provider' };
        }

        // Resolve a source if the UI didn't pin one: prefer a decryptable session.
        let src = { browser, profile };
        if (!src.browser || !src.profile) {
            const found = await this.discover(provider);
            const best = found.find(f => f.decryptable) || found[0];
            if (!best) {
                return { success: false, error: `No ${provider} login found in any installed browser. Sign in with your browser first.` };
            }
            src = { browser: best.browser, profile: best.profile, profileLabel: best.profileLabel };
        }

        // 1) Snapshot the current (possibly-working) session for rollback.
        let before = [];
        try {
            before = await this.snapshot(provider);
        } catch (_) { /* non-fatal; we just won't be able to roll back */ }

        // 2) Read + decrypt from the real browser. A provider can authenticate
        //    purely out of localStorage (DeepSeek), so a cookie-import failure
        //    is only fatal once localStorage has come back empty too.
        let cookies = [];
        let cookieError = null;
        try {
            cookies = await cookieImport.importCookies(provider, src.browser, src.profile);
        } catch (e) {
            cookieError = e.message;
        }

        const localStorageEntries = cookieImport.importLocalStorage(provider, src.browser, src.profile);
        const lsCount = Object.keys(localStorageEntries).length;

        if (cookies.length === 0 && lsCount === 0) {
            return {
                success: false,
                error: cookieError || `No ${provider} session found in ${src.browser}. Sign in there first, then try again.`,
                browser: src.browser,
                profile: src.profile
            };
        }

        // 3) Inject (clears partition, sets, reloads the view).
        let applied = { success: true, setCount: 0, errorCount: 0 };
        if (cookies.length > 0) {
            applied = await this.applyProviderCookies(provider, cookies);
            if (!applied || applied.success === false) {
                return { success: false, error: (applied && applied.error) || 'Failed to apply cookies', browser: src.browser, profile: src.profile };
            }
        }

        // 3b) Then localStorage, onto the document the reload above produced.
        //     Reload again so the page's bootstrap reads the token we just wrote.
        console.log(`[Sync] ${provider}: ${cookies.length} cookies, ${lsCount} localStorage entries from ${src.browser}/${src.profile}`);

        if (lsCount > 0) {
            try {
                const n = await this.applyProviderLocalStorage(provider, localStorageEntries);
                console.log(`[Sync] ${provider}: applied ${n} localStorage entries`);
                const wc = this.browserManager.getWebContents(provider);
                if (wc && !wc.isDestroyed()) {
                    await new Promise(resolve => {
                        wc.once('did-finish-load', resolve);
                        wc.reload();
                        setTimeout(resolve, 10000); // don't hang the sync on a slow page
                    });
                }
            } catch (_) { /* verification below is the real arbiter */ }
        }

        // 4) Verify the account is actually logged in.
        const verified = await this.verify(provider);
        console.log(`[Sync] ${provider}: verified=${verified}`);

        // 5) Roll back only on a definite failure. `null` = couldn't verify (no
        //    view) — keep the import rather than destroying a possibly-good session.
        if (verified === false) {
            let rolledBack = false;
            if (before.length > 0) {
                try {
                    await this.applyProviderCookies(provider, before);
                    rolledBack = true;
                } catch (_) { /* best effort */ }
            }
            return {
                success: false,
                verified: false,
                rolledBack,
                browser: src.browser,
                profile: src.profile,
                profileLabel: src.profileLabel,
                error: rolledBack
                    ? 'Imported cookies did not log you in — restored your previous session.'
                    : 'Imported cookies did not log you in.'
            };
        }

        return {
            success: true,
            verified: verified === true, // true, or null→false-ish but success
            browser: src.browser,
            profile: src.profile,
            profileLabel: src.profileLabel,
            setCount: applied.setCount,
            imported: cookies.length
        };
    }
}

module.exports = { SessionBroker, AUTH_METHODS };
