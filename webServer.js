const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { config, diagnostics } = require('./config');
const { expandInput } = require('./parser');
const { detectPhysicalInterface } = require('./xrayRunner');
const { Scan, saveResults } = require('./scan');
const { version } = require('./package.json');

const assets = new Map([
    ['/', ['index.html', 'text/html']],
    ['/duplicates.js', ['duplicates.js', 'text/javascript']],
    ['/app.js', ['app.js', 'text/javascript']],
    ['/style.css', ['style.css', 'text/css']]
]);

async function readJson(req) {
    let body = '';
    req.setEncoding('utf8');
    for await (const chunk of req) {
        body += chunk;
        if (body.length > 4 * 1024 * 1024) throw new Error('Список слишком большой');
    }
    return JSON.parse(body);
}

function createServer({ check = diagnostics, expand = expandInput, test, save = saveResults } = {}) {
    let current;
    return http.createServer(async (req, res) => {
        const json = (value, status = 200) => {
            res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify(value));
        };
        res.setHeader('Cache-Control', 'no-store');
        try {
            const route = req.url;
            if (assets.has(route)) {
                const [file, type] = assets.get(route);
                const content = fs.readFileSync(path.join(__dirname, 'public', file));
                res.writeHead(200, { 'Content-Type': type + '; charset=utf-8' });
                return res.end(content);
            }
            if (route === '/api/settings') {
                return json({ ...config, version, issues: check(config), directInterface: detectPhysicalInterface(true) });
            }
            if (route === '/api/results') {
                const file = path.join(__dirname, 'results.json');
                return json(fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : []);
            }
            if (req.method !== 'POST' || !req.headers['content-type']?.startsWith('application/json'))
                return json({ error: 'Неизвестный запрос' }, 404);
            const payload = await readJson(req);
            if (route === '/api/control') {
                const action = payload.action;
                if (!current || current.id !== payload.id) return json({ error: 'Проверка завершена' }, 409);
                if (!['pause', 'resume', 'stop'].includes(action)) return json({ error: 'Нет такого действия' }, 400);
                current[action]();
                return json({ action });
            }
            if (route !== '/api/scan') return json({ error: 'Нет такого пути' }, 404);
            if (current) return json({ error: 'Дождитесь завершения текущей проверки' }, 409);
            const issues = check(config);
            if (issues.length) return json({ error: issues.join(' ') }, 422);
            const scan = new Scan();
            current = scan;
            scan.id = randomUUID();
            res.on('close', () => { if (!res.writableEnded) scan.stop(); });
            res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8' });
            const send = data => {
                if (!res.destroyed) res.write(JSON.stringify(data) + '\n');
            };
            try {
                send({ type: 'start', id: scan.id });
                const nodes = await expand(String(payload.data || ''), {
                    hwid: String(payload.hwid || ''), userAgent: String(payload.userAgent || 'v2rayN/7.0'),
                    signal: scan.signal
                });
                scan.signal.throwIfAborted();
                const warnings = nodes.warnings || [];
                if (!nodes.length) {
                    send({ type: 'error', error: warnings.join('\n') || 'Нет подходящих конфигураций. Проверьте формат ссылок.' });
                    return;
                }
                send({ type: 'ready', total: nodes.length, warnings });
                const bypassVpn = payload.bypassVpn !== false;
                const results = await scan.run(nodes, {
                    bypassVpn, directInterface: bypassVpn ? detectPhysicalInterface(true) : null
                }, (item, done, total) => send({ type: 'result', item, done, total }), test);
                scan.signal.throwIfAborted();
                try { save(results); }
                catch { send({ type: 'warning', message: 'Не удалось сохранить файлы результатов' }); }
                send({ type: 'done' });
            } catch {
                send(scan.signal.aborted ? { type: 'stopped' } : { type: 'error', error: 'Ошибка обработки списка серверов' });
            } finally {
                scan.stop();
                current = null;
                res.end();
            }
        } catch {
            if (!res.headersSent) json({ error: 'Не удалось обработать запрос или прочитать файл' }, 400);
        }
    });
}

function startWebServer(port = 3333) {
    const server = createServer();
    server.on('error', err => {
        console.error(err.code === 'EADDRINUSE' ? 'Порт занят. Выберите другой через --port.' : err.message);
        process.exitCode = 1;
    });
    server.listen(port, '127.0.0.1', () => {
        console.log('AI VPN Checker — http://127.0.0.1:' + server.address().port);
    });
    return server;
}

module.exports = { createServer, startWebServer };
