const { execFile } = require('node:child_process');

function runCurl(args, signal) {
    return new Promise(resolve => {
        execFile('curl.exe', args, { timeout: 8000, maxBuffer: 1024 * 1024, signal,
            windowsHide: true }, (err, stdout) => {
            if (!err) return resolve({ stdout: stdout.trim() });
            const error = err.code === 'ENOENT' ? 'Не найден curl.exe'
                : err.code === 28 || err.killed ? 'Таймаут'
                : err.name === 'AbortError' ? 'Остановлено' : 'Ошибка curl (' + err.code + ')';
            resolve({ error });
        });
    });
}

function parseResponse({ stdout = '', error }) {
    const [codeText, seconds, redirect = ''] = stdout.split('|');
    const code = Number(codeText) || 0;
    const latency = code && Number.isFinite(Number(seconds)) ? Math.round(Number(seconds) * 1000) : null;
    return { code, latency, redirect, status: code ? 'HTTP ' + code : error || 'Нет ответа' };
}

function summarize(geoResult, responses) {
    let geo = {};
    let geoError = geoResult.error;
    if (!geoError) {
        try {
            const data = JSON.parse(geoResult.stdout);
            if (data.status === 'success') geo = data;
            else geoError = 'Геолокация недоступна';
        } catch { geoError = 'Некорректный ответ геосервиса'; }
    }
    const [api, gemini, chat, claude] = responses.map(parseResponse);
    const captcha = gemini.redirect.includes('/sorry/');
    const apiOk = [200, 400].includes(api.code);
    const webOk = [200, 302, 303].includes(gemini.code) && !captcha;
    function site({ code, status, latency }) {
        return { ok: [200, 301, 302, 307, 308].includes(code), code, status, latency };
    }
    const ai = {
        antigravity: {
            ok: apiOk && webOk,
            status: 'API — ' + api.status + ', Gemini — ' + gemini.status + (captcha ? ' (капча)' : ''),
            latency: api.latency,
            apiCode: api.code, geminiCode: gemini.code, geminiLatency: gemini.latency
        },
        openai: site(chat),
        claude: site(claude)
    };
    const times = [api, gemini, chat, claude].map(r => r.latency).filter(Number.isFinite);
    const alive = !geoError || [api, gemini, chat, claude].some(r => r.code);
    return {
        latencyMetric: 'http-mean', alive, error: alive ? undefined : 'Нет ответов HTTP', geoError,
        latencyMs: times.length ? Math.round(times.reduce((a, b) => a + b, 0) / times.length) : null,
        ip: geo.query, country: geo.country, countryCode: geo.countryCode, city: geo.city,
        isp: geo.isp || geo.org, asn: geo.as, isDatacenter: Boolean(geo.hosting),
        ai, score: 2 * Number(ai.antigravity.ok) + Number(ai.openai.ok) + Number(ai.claude.ok)
    };
}

async function testNode(proxyPort, signal) {
    const proxy = 'http://127.0.0.1:' + proxyPort;
    const geo = await runCurl(['-x', proxy, '-s', '--max-time', '6', 'http://ip-api.com/json'], signal);
    signal?.throwIfAborted();
    const urls = [
        'https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyA4Q9TestDummyKey123',
        'https://gemini.google.com', 'https://chatgpt.com', 'https://claude.ai'
    ];
    const responses = await Promise.all(urls.map(url => runCurl([
        '-x', proxy, '-s', '-o', 'NUL', '-w', '%{http_code}|%{time_total}|%{redirect_url}',
        '--max-time', '7', url
    ], signal)));
    return summarize(geo, responses);
}

module.exports = { testNode, summarize };
