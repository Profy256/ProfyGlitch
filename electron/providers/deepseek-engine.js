/**
 * Profy Glitch — Built by Kafeero Proferious — DeepSeek Engine v1.0.0
 * Runs inside chat.deepseek.com BrowserView context. Uses session cookies for auth,
 * and streams responses via SSE from DeepSeek's internal chat API.
 */
(function() {
    if (window.__profyDeepSeek) return;

    var DEEPSEEK_BASE = 'https://chat.deepseek.com';
    var TIMEOUT = 360000;

    // ─── State ───────────────────────────────────────
    var _conversationId = null;
    var _cachedToken = null;

    // ─── Auth Token ─────────────────────────────────
    async function _getToken() {
        if (_cachedToken) return _cachedToken;
        // DeepSeek stores auth token in localStorage
        try {
            var token = localStorage.getItem('userToken') || localStorage.getItem('token');
            if (token) {
                try { token = JSON.parse(token); } catch(e) {}
                if (typeof token === 'object' && token.value) token = token.value;
                if (typeof token === 'string' && token.length > 10) {
                    _cachedToken = token;
                    return _cachedToken;
                }
            }
        } catch(e) {}

        // Fallback: try to get from cookie or session endpoint
        try {
            var res = await fetch('/api/v0/users/current', { credentials: 'include' });
            if (res.ok) {
                var data = await res.json();
                if (data && data.data && data.data.token) {
                    _cachedToken = data.data.token;
                    return _cachedToken;
                }
            }
        } catch(e) {}

        throw new Error('Not logged in to DeepSeek');
    }

    // ─── Create Conversation ─────────────────────────
    async function _createConversation(token) {
        var res = await fetch('/api/v0/chat/create_conversation', {
            method: 'POST',
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': 'Bearer ' + token
            },
            body: JSON.stringify({ character_id: null })
        });

        if (res.status === 401 || res.status === 403) {
            _cachedToken = null;
            throw new Error('DeepSeek auth error (' + res.status + ')');
        }
        if (!res.ok) {
            var errBody = await res.text().catch(function() { return ''; });
            throw new Error('DeepSeek conv create failed (' + res.status + '): ' + errBody.substring(0, 200));
        }

        var data = await res.json();
        if (!data || !data.data || !data.data.id) {
            throw new Error('DeepSeek: unexpected conv response');
        }
        return data.data.id;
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
                    // DeepSeek SSE: choices[0].delta.content
                    if (parsed.choices && parsed.choices[0] && parsed.choices[0].delta) {
                        var content = parsed.choices[0].delta.content;
                        if (content) fullText += content;
                    }
                    // Also handle thinking tokens (r1 style)
                    if (parsed.choices && parsed.choices[0] && parsed.choices[0].delta && parsed.choices[0].delta.reasoning_content) {
                        // Skip reasoning/thinking tokens — return only final answer
                    }
                } catch(e) {}
            }
        }

        reader.releaseLock();
        return fullText;
    }

    // ─── Send Message ───────────────────────────────
    async function send(message) {
        var token = await _getToken();

        if (!_conversationId) {
            _conversationId = await _createConversation(token);
            console.log('[Profy Glitch DeepSeek] Created new conversation:', _conversationId);
        } else {
            console.log('[Profy Glitch DeepSeek] Continuing conversation:', _conversationId);
        }

        var controller = new AbortController();
        var timeoutId = setTimeout(function() { controller.abort(); }, TIMEOUT);

        var payload = {
            chat_session_id: _conversationId,
            parent_message_id: null,
            prompt: message,
            ref_file_ids: [],
            thinking_enabled: false,
            search_enabled: false
        };

        try {
            var res = await fetch('/api/v0/chat/completion', {
                method: 'POST',
                credentials: 'include',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'text/event-stream',
                    'Authorization': 'Bearer ' + token
                },
                body: JSON.stringify(payload),
                signal: controller.signal
            });

            if (res.status === 401 || res.status === 403) {
                clearTimeout(timeoutId);
                _cachedToken = null;
                _conversationId = null;
                throw new Error('DeepSeek auth error (' + res.status + ')');
            }

            if (res.status === 404 || res.status === 410) {
                clearTimeout(timeoutId);
                console.log('[Profy Glitch DeepSeek] Conversation expired, creating new...');
                _conversationId = await _createConversation(token);
                payload.chat_session_id = _conversationId;

                var retryController = new AbortController();
                var retryTimeoutId = setTimeout(function() { retryController.abort(); }, TIMEOUT);

                res = await fetch('/api/v0/chat/completion', {
                    method: 'POST',
                    credentials: 'include',
                    headers: {
                        'Content-Type': 'application/json',
                        'Accept': 'text/event-stream',
                        'Authorization': 'Bearer ' + token
                    },
                    body: JSON.stringify(payload),
                    signal: retryController.signal
                });

                if (!res.ok) {
                    clearTimeout(retryTimeoutId);
                    throw new Error('DeepSeek retry failed (' + res.status + ')');
                }
                var result = await _parseStream(res);
                clearTimeout(retryTimeoutId);
                return result;
            }

            if (res.status === 429) {
                clearTimeout(timeoutId);
                throw new Error('DeepSeek rate limited');
            }

            if (!res.ok) {
                clearTimeout(timeoutId);
                var errBody = await res.text().catch(function() { return ''; });
                throw new Error('DeepSeek error (' + res.status + '): ' + errBody.substring(0, 200));
            }

            var result = await _parseStream(res);
            clearTimeout(timeoutId);
            return result;
        } catch(e) {
            if (e.message && (e.message.includes('404') || e.message.includes('410'))) {
                _conversationId = null;
            }
            throw e;
        }
    }

    function newConversation() {
        _conversationId = null;
        console.log('[Profy Glitch DeepSeek] Conversation reset');
    }

    window.__profyDeepSeek = { send: send, newConversation: newConversation };
    console.log('[Profy Glitch] DeepSeek engine loaded');
    // Pre-warm auth token
    _getToken().catch(function(){});
})();
