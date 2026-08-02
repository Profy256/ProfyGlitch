/**
 * Profy Glitch — Built by Kafeero Proferious — Qwen Engine v1.0.0
 * Runs inside qwen.ai BrowserView context. Uses session cookies for auth
 * and streams responses via SSE from Qwen's internal chat API.
 */
(function() {
    if (window.__profyQwen) return;

    var QWEN_BASE = 'https://qwen.ai';
    var TIMEOUT = 360000;

    // ─── State ───────────────────────────────────────
    var _sessionId = null;
    var _parentId = null;

    // ─── Check Auth ──────────────────────────────────
    async function _checkAuth() {
        // Qwen uses cookie-based session — verify by hitting the user info endpoint
        var res = await fetch('/api/v1/me', { credentials: 'include' });
        if (res.status === 401 || res.status === 403) {
            throw new Error('Not logged in to Qwen');
        }
        if (!res.ok) {
            throw new Error('Qwen session check failed (' + res.status + ')');
        }
        return true;
    }

    // ─── Create Session ──────────────────────────────
    async function _createSession() {
        var res = await fetch('/api/v1/chat/sessions', {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ model: 'qwen-max', name: 'Profy Glitch Session' })
        });

        if (res.status === 401 || res.status === 403) {
            throw new Error('Qwen auth error (' + res.status + ')');
        }
        if (!res.ok) {
            var errBody = await res.text().catch(function() { return ''; });
            throw new Error('Qwen session create failed (' + res.status + '): ' + errBody.substring(0, 200));
        }

        var data = await res.json();
        // Try multiple possible response shapes
        var sessionId = (data.data && data.data.id) || data.id || data.session_id;
        if (!sessionId) {
            throw new Error('Qwen: could not parse session id from response');
        }
        return sessionId;
    }

    // ─── SSE Stream Parser ──────────────────────────
    async function _parseStream(response) {
        var reader = response.body.getReader();
        var decoder = new TextDecoder();
        var fullText = '';
        var buffer = '';

        while (true) {
            var chunk = await reader.read();
            if (chunk.done) break;

            buffer += decoder.decode(chunk.value, { stream: true });
            var lines = buffer.split('\n');
            buffer = lines.pop() || '';

            for (var i = 0; i < lines.length; i++) {
                var line = lines[i].trim();
                if (!line.startsWith('data: ')) continue;
                var data = line.slice(6).trim();
                if (data === '[DONE]') continue;

                try {
                    var parsed = JSON.parse(data);

                    // Track parent message id for conversation continuity
                    if (parsed.id) _parentId = parsed.id;

                    // Shape 1: OpenAI-compatible delta
                    if (parsed.choices && parsed.choices[0] && parsed.choices[0].delta) {
                        var content = parsed.choices[0].delta.content;
                        if (content) fullText += content;
                    }
                    // Shape 2: Qwen-native output
                    else if (parsed.output && parsed.output.text) {
                        fullText = parsed.output.text; // Qwen replaces, not appends
                    }
                    // Shape 3: content array
                    else if (parsed.content) {
                        if (typeof parsed.content === 'string') fullText += parsed.content;
                    }
                } catch(e) {}
            }
        }

        reader.releaseLock();
        return fullText;
    }

    // ─── Send Message ───────────────────────────────
    async function send(message) {
        // Ensure we have a session
        if (!_sessionId) {
            await _checkAuth();
            _sessionId = await _createSession();
            console.log('[Profy Glitch Qwen] Created new session:', _sessionId);
        } else {
            console.log('[Profy Glitch Qwen] Continuing session:', _sessionId);
        }

        var controller = new AbortController();
        var timeoutId = setTimeout(function() { controller.abort(); }, TIMEOUT);

        var payload = {
            model: 'qwen-max',
            messages: [{ role: 'user', content: message }],
            stream: true,
            session_id: _sessionId
        };

        if (_parentId) payload.parent_id = _parentId;

        try {
            var res = await fetch('/api/v1/chat/completions', {
                method: 'POST',
                credentials: 'include',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'text/event-stream'
                },
                body: JSON.stringify(payload),
                signal: controller.signal
            });

            if (res.status === 401 || res.status === 403) {
                clearTimeout(timeoutId);
                _sessionId = null;
                _parentId = null;
                throw new Error('Qwen auth error (' + res.status + ')');
            }

            if (res.status === 404 || res.status === 410) {
                clearTimeout(timeoutId);
                console.log('[Profy Glitch Qwen] Session expired, creating new...');
                _sessionId = await _createSession();
                _parentId = null;
                payload.session_id = _sessionId;
                delete payload.parent_id;

                var retryController = new AbortController();
                var retryTimeoutId = setTimeout(function() { retryController.abort(); }, TIMEOUT);

                res = await fetch('/api/v1/chat/completions', {
                    method: 'POST',
                    credentials: 'include',
                    headers: {
                        'Content-Type': 'application/json',
                        'Accept': 'text/event-stream'
                    },
                    body: JSON.stringify(payload),
                    signal: retryController.signal
                });

                if (!res.ok) {
                    clearTimeout(retryTimeoutId);
                    throw new Error('Qwen retry failed (' + res.status + ')');
                }
                var result = await _parseStream(res);
                clearTimeout(retryTimeoutId);
                return result;
            }

            if (res.status === 429) {
                clearTimeout(timeoutId);
                throw new Error('Qwen rate limited');
            }

            if (!res.ok) {
                clearTimeout(timeoutId);
                var errBody = await res.text().catch(function() { return ''; });
                throw new Error('Qwen error (' + res.status + '): ' + errBody.substring(0, 200));
            }

            var result = await _parseStream(res);
            clearTimeout(timeoutId);
            return result;
        } catch(e) {
            if (e.message && (e.message.includes('404') || e.message.includes('410'))) {
                _sessionId = null;
                _parentId = null;
            }
            throw e;
        }
    }

    function newConversation() {
        _sessionId = null;
        _parentId = null;
        console.log('[Profy Glitch Qwen] Conversation reset');
    }

    window.__profyQwen = { send: send, newConversation: newConversation };
    console.log('[Profy Glitch] Qwen engine loaded');
})();
