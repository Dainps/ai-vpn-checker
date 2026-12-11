const { execFile } = require('child_process');

function runCurl(args, timeoutMs = 8000) {
    return new Promise((resolve) => {
        const t0 = Date.now();
        execFile('curl.exe', args, { timeout: timeoutMs, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
            const latencyMs = Date.now() - t0;
            if (err) {
                return resolve({ ok: false, error: err.message, latencyMs });
            }
            resolve({ ok: true, stdout: stdout.trim(), latencyMs });
        });
    });
}

async function testNode(proxyPort) {
    const proxy = `http://127.0.0.1:${proxyPort}`;

    // 1. IP & Geo via ip-api
    const ipRes = await runCurl([
        '-x', proxy,
        '-s',
        '--max-time', '6',
        'http://ip-api.com/json'
    ], 7000);

    if (!ipRes.ok || !ipRes.stdout) {
        return {
            alive: false,
            error: 'OFFLINE_OR_TIMEOUT',
            latencyMs: ipRes.latencyMs
        };
    }

    let geo = {};
    try {
        geo = JSON.parse(ipRes.stdout);
        if (geo.status !== 'success') {
            return { alive: false, error: 'BAD_IP_RESPONSE', latencyMs: ipRes.latencyMs };
        }
    } catch {
        return { alive: false, error: 'INVALID_JSON', latencyMs: ipRes.latencyMs };
    }

    // 2. Parallel tests using curl.exe
    const formatStr = '%{http_code}|%{time_total}|%{redirect_url}';

    const [googleApiRes, geminiRes, chatgptRes, claudeRes] = await Promise.all([
        // Google Generative Language API (Antigravity core endpoint).
        // Passing a dummy key triggers:
        // - 400 (API_KEY_INVALID) if the location/IP is ALLOWED by Google.
        // - 403 (User location is not supported) if the IP is GEO-BLOCKED / BANNED by Google.
        runCurl(['-x', proxy, '-s', '-o', 'NUL', '-w', formatStr, '--max-time', '7', 'https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyA4Q9TestDummyKey123'], 8000),
        // Gemini Web
        runCurl(['-x', proxy, '-s', '-o', 'NUL', '-w', formatStr, '--max-time', '7', 'https://gemini.google.com'], 8000),
        // ChatGPT
        runCurl(['-x', proxy, '-s', '-o', 'NUL', '-w', formatStr, '--max-time', '7', 'https://chatgpt.com'], 8000),
        // Claude
        runCurl(['-x', proxy, '-s', '-o', 'NUL', '-w', formatStr, '--max-time', '7', 'https://claude.ai'], 8000)
    ]);

    function parseCurlOut(res) {
        if (!res.ok) return { code: 0, time: res.latencyMs, redirect: '', error: res.error };
        const parts = res.stdout.split('|');
        return {
            code: parseInt(parts[0] || '0', 10),
            time: Math.round(parseFloat(parts[1] || '0') * 1000) || res.latencyMs,
            redirect: parts[2] || ''
        };
    }

    const gApi = parseCurlOut(googleApiRes);
    const gemini = parseCurlOut(geminiRes);
    const chatgpt = parseCurlOut(chatgptRes);
    const claude = parseCurlOut(claudeRes);

    // Antigravity & Google Gemini:
    // 1. Google API returns 400 (API_KEY_INVALID) when connection is accepted, but 403 when location is banned.
    const isGoogleApiOk = gApi.code === 400 || gApi.code === 200;
    // 2. Gemini web redirects to accounts.google.com (302) or loads (200). If blocked, redirects to /sorry/index.
    const isGeminiOk = (gemini.code === 200 || gemini.code === 302 || gemini.code === 303) && !gemini.redirect.includes('/sorry/');
    const antigravityOk = isGoogleApiOk && isGeminiOk;

    // ChatGPT:
    // 200 / 307 / 308 = OK. 403 = Cloudflare blocked.
    const chatgptOk = [200, 301, 302, 307, 308].includes(chatgpt.code);

    // Claude:
    // 200 / 301 / 302 / 307 = OK. 403 = Datacenter IP blocked.
    const claudeOk = [200, 301, 302, 307, 308].includes(claude.code);

    let score = 0;
    if (antigravityOk) score += 2;
    if (chatgptOk) score += 1;
    if (claudeOk) score += 1;

    let antiStatusText = 'OK';
    if (!isGoogleApiOk && gApi.code === 403) antiStatusText = '403 Геоблок API';
    else if (!isGeminiOk && gemini.redirect.includes('/sorry/')) antiStatusText = 'Google Captcha';
    else if (!isGoogleApiOk || !isGeminiOk) antiStatusText = `Ошибка (${gApi.code || gemini.code})`;

    return {
        alive: true,
        latencyMs: ipRes.latencyMs,
        ip: geo.query || 'Unknown',
        country: geo.country || 'Unknown',
        countryCode: geo.countryCode || '',
        city: geo.city || '',
        isp: geo.isp || geo.org || 'Unknown',
        asn: geo.as || '',
        isDatacenter: Boolean(geo.hosting),
        ai: {
            antigravity: {
                ok: antigravityOk,
                status: antiStatusText,
                latency: gApi.time || gemini.time
            },
            openai: {
                ok: chatgptOk,
                status: chatgpt.code ? `HTTP ${chatgpt.code}` : 'Таймаут',
                latency: chatgpt.time
            },
            claude: {
                ok: claudeOk,
                status: claude.code ? `HTTP ${claude.code}` : 'Таймаут',
                latency: claude.time
            }
        },
        score
    };
}

module.exports = { testNode };
