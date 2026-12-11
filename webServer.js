const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { expandInput } = require('./parser');
const { testSingleNode, detectPhysicalInterface } = require('./xrayRunner');

const pendingJobs = new Map();

function getHtml() {
    return `<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI VPN Scanner — Проверка серверов для Antigravity и ИИ</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body { background: #0f172a; color: #f8fafc; font-family: ui-sans-serif, system-ui, sans-serif; }
        .glass { background: rgba(30, 41, 59, 0.7); backdrop-filter: blur(12px); border: 1px solid rgba(255, 255, 255, 0.08); }
        .badge-green { background: #064e3b; color: #34d399; border: 1px solid #059669; }
        .badge-red { background: #450a0a; color: #f87171; border: 1px solid #dc2626; }
        .badge-yellow { background: #451a03; color: #fbbf24; border: 1px solid #d97706; }
    </style>
</head>
<body class="min-h-screen p-4 md:p-8">
    <div class="max-w-6xl mx-auto space-y-6">
        <!-- Header -->
        <div class="glass p-6 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div>
                <h1 class="text-2xl md:text-3xl font-bold bg-gradient-to-r from-blue-400 via-indigo-400 to-purple-400 bg-clip-text text-transparent">
                    AI VPN & Proxy Scanner
                </h1>
                <p class="text-slate-400 text-sm mt-1">
                    Проверка VLESS/VMess/Trojan на блокировки: Antigravity, Google Gemini, OpenAI, Claude.
                </p>
            </div>
            <div class="flex items-center gap-2">
                <span id="status-pill" class="text-xs px-3 py-1.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
                    Готов к работе
                </span>
            </div>
        </div>

        <!-- Input Section -->
        <div class="glass p-6 rounded-2xl space-y-4">
            <div class="flex justify-between items-center">
                <label class="font-medium text-slate-300 text-sm">
                    Вставь ссылки серверов или ссылки на подписку:
                </label>
                <div class="flex gap-2">
                    <button onclick="pasteClipboard()" class="text-xs bg-slate-700 hover:bg-slate-600 px-3 py-1.5 rounded-lg transition">
                        📋 Вставить из буфера
                    </button>
                    <button onclick="clearInput()" class="text-xs bg-slate-800 hover:bg-slate-700 px-3 py-1.5 rounded-lg text-slate-400 transition">
                        Очистить
                    </button>
                </div>
            </div>

            <textarea id="links-input" rows="4" placeholder="vless://...&#10;или https://... (подписка VLESS / Xray JSON)&#10;можно несколько подписок сразу" 
                class="w-full bg-slate-900 border border-slate-700 rounded-xl p-3 text-xs md:text-sm font-mono text-slate-200 focus:outline-none focus:border-indigo-500"></textarea>

            <div class="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div class="md:col-span-2">
                    <label class="block text-xs text-slate-400 mb-1">HWID устройства (опционально — для подписок с привязкой x-hwid):</label>
                    <input id="hwid-input" type="text" placeholder="Оставь пустым для обычных подписок или вставь свой HWID из Happ"
                        class="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-indigo-500" />
                </div>
                <div>
                    <label class="block text-xs text-slate-400 mb-1">User-Agent запроса подписки:</label>
                    <select id="ua-select" class="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-indigo-500">
                        <option value="v2rayN/7.0">v2rayN/7.0 (чистые VLESS-ссылки)</option>
                        <option value="Happ/4.3.0">Happ/4.3.0 (Xray JSON конфиги)</option>
                        <option value="v2RayTun/2.0">v2RayTun/2.0</option>
                    </select>
                </div>
            </div>

            <div id="warning-banner" class="hidden p-3 rounded-xl bg-amber-950/60 border border-amber-700/70 text-amber-300 text-xs"></div>

            <div class="flex flex-wrap items-center justify-between gap-4 pt-2">
                <div class="flex flex-wrap items-center gap-4 text-sm">
                    <label class="flex items-center gap-2 cursor-pointer text-slate-300">
                        <input type="checkbox" id="bypass-vpn" checked class="rounded bg-slate-800 border-slate-700 text-emerald-500 focus:ring-0">
                        <span>🔌 Всегда мимо VPN <span id="direct-iface-label" class="text-xs text-emerald-400"></span></span>
                    </label>
                    <label class="flex items-center gap-2 cursor-pointer text-slate-300">
                        <input type="checkbox" id="filter-antigravity" onchange="applyFilter()" class="rounded bg-slate-800 border-slate-700 text-indigo-500 focus:ring-0">
                        <span>Показать только рабочие для Antigravity</span>
                    </label>
                </div>
                <div class="flex items-center gap-3">
                    <button id="btn-export-all" onclick="exportAllLinks()" style="display:none;" class="bg-slate-800 hover:bg-slate-700 text-slate-300 px-3 py-2.5 rounded-xl text-xs font-medium transition">
                        📋 Все VLESS
                    </button>
                    <button id="btn-export" onclick="exportTopLinks()" style="display:none;" class="bg-slate-700 hover:bg-slate-600 text-slate-200 px-4 py-2.5 rounded-xl text-sm font-medium transition">
                        📥 Скопировать ТОП-серверы
                    </button>
                    <button id="btn-scan" onclick="startScan()" class="bg-indigo-600 hover:bg-indigo-500 text-white px-6 py-2.5 rounded-xl text-sm font-medium shadow-lg shadow-indigo-500/25 transition flex items-center gap-2">
                        <span>🚀 Сканировать серверы</span>
                    </button>
                </div>
            </div>
        </div>

        <!-- Progress bar -->
        <div id="progress-container" class="hidden glass p-4 rounded-xl space-y-2">
            <div class="flex justify-between text-xs text-slate-400">
                <span id="progress-text">Подготовка и загрузка подписок...</span>
                <span id="progress-percent">0%</span>
            </div>
            <div class="w-full bg-slate-800 rounded-full h-2 overflow-hidden">
                <div id="progress-bar" class="bg-indigo-500 h-2 rounded-full transition-all duration-300" style="width: 0%"></div>
            </div>
        </div>

        <!-- Results Table -->
        <div class="glass rounded-2xl overflow-hidden">
            <div class="p-4 border-b border-slate-800 flex justify-between items-center">
                <h2 class="font-semibold text-slate-200 text-sm">Результаты сканирования (<span id="count-total">0</span>)</h2>
                <span class="text-xs text-slate-400">Сортировка: лучший рейтинг и минимальный пинг</span>
            </div>
            <div class="overflow-x-auto">
                <table class="w-full text-left text-xs md:text-sm">
                    <thead class="bg-slate-800/50 text-slate-400 uppercase text-[10px] tracking-wider border-b border-slate-800">
                        <tr>
                            <th class="p-3">#</th>
                            <th class="p-3">Рейтинг</th>
                            <th class="p-3">Сервер</th>
                            <th class="p-3">Локация / ISP</th>
                            <th class="p-3">Пинг</th>
                            <th class="p-3">Antigravity / Gemini</th>
                            <th class="p-3">ChatGPT</th>
                            <th class="p-3">Claude</th>
                            <th class="p-3 text-right">Действие</th>
                        </tr>
                    </thead>
                    <tbody id="results-tbody" class="divide-y divide-slate-800 font-normal text-slate-300">
                        <tr>
                            <td colspan="9" class="p-8 text-center text-slate-500 text-sm">
                                Вставьте ссылки серверов или подписок и нажмите «Сканировать серверы».
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <script>
        let allResults = [];
        let isScanning = false;

        async function pasteClipboard() {
            try {
                const text = await navigator.clipboard.readText();
                if (text) document.getElementById('links-input').value = text;
            } catch {
                alert('Не удалось прочитать буфер обмена. Вставьте ссылки вручную через Ctrl+V.');
            }
        }

        function clearInput() {
            document.getElementById('links-input').value = '';
        }

        async function startScan() {
            if (isScanning) return;
            const text = document.getElementById('links-input').value.trim();
            const hwid = document.getElementById('hwid-input').value.trim();
            const userAgent = document.getElementById('ua-select').value;
            const bypassVpn = document.getElementById('bypass-vpn').checked;
            if (!text) {
                alert('Пожалуйста, вставьте хотя бы одну ссылку или URL подписки.');
                return;
            }
            try { localStorage.setItem('ai_vpn_checker_hwid', hwid); } catch {}
            const wb = document.getElementById('warning-banner');
            wb.classList.add('hidden');
            wb.textContent = '';

            allResults = [];
            renderTable();
            isScanning = true;
            document.getElementById('btn-scan').disabled = true;
            document.getElementById('btn-scan').classList.add('opacity-50');
            document.getElementById('progress-container').classList.remove('hidden');
            document.getElementById('status-pill').textContent = 'Идет сканирование...';
            document.getElementById('status-pill').className = 'text-xs px-3 py-1.5 rounded-full bg-indigo-950 text-indigo-400 border border-indigo-700 animate-pulse';

            let jobId = '';
            try {
                const prep = await fetch('/api/prepare', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json; charset=utf-8' },
                    body: JSON.stringify({ data: text, hwid, userAgent, bypassVpn })
                });
                const pj = await prep.json();
                jobId = pj.jobId || '';
            } catch (err) {
                isScanning = false;
                document.getElementById('btn-scan').disabled = false;
                document.getElementById('btn-scan').classList.remove('opacity-50');
                document.getElementById('status-pill').textContent = 'Ошибка';
                return;
            }

            const evtSource = new EventSource('/api/scan?job=' + encodeURIComponent(jobId));

            evtSource.addEventListener('progress', (e) => {
                const d = JSON.parse(e.data);
                document.getElementById('progress-text').textContent = \`Проверено \${d.current} из \${d.total}: \${d.name}\`;
                const pct = Math.round((d.current / d.total) * 100);
                document.getElementById('progress-bar').style.width = pct + '%';
                document.getElementById('progress-percent').textContent = pct + '%';
            });

            evtSource.addEventListener('result', (e) => {
                const item = JSON.parse(e.data);
                allResults.push(item);
                allResults.sort((a, b) => (b.score - a.score) || (a.latencyMs - b.latencyMs));
                renderTable();
            });

            evtSource.addEventListener('done', () => {
                evtSource.close();
                isScanning = false;
                document.getElementById('btn-scan').disabled = false;
                document.getElementById('btn-scan').classList.remove('opacity-50');
                document.getElementById('status-pill').textContent = 'Готово';
                document.getElementById('status-pill').className = 'text-xs px-3 py-1.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-700';
                if (allResults.length > 0) {
                    document.getElementById('btn-export').style.display = 'inline-block';
                    document.getElementById('btn-export-all').style.display = 'inline-block';
                }
            });

            evtSource.addEventListener('scan_error', (e) => {
                evtSource.close();
                isScanning = false;
                document.getElementById('btn-scan').disabled = false;
                document.getElementById('btn-scan').classList.remove('opacity-50');
                document.getElementById('status-pill').textContent = 'Нет серверов';
                try {
                    const d = JSON.parse(e.data);
                    const wb = document.getElementById('warning-banner');
                    wb.textContent = '⚠️ ' + (d.error || 'Не найдено рабочих ссылок');
                    wb.classList.remove('hidden');
                } catch {}
            });

            evtSource.addEventListener('error', () => {
                evtSource.close();
                isScanning = false;
                document.getElementById('btn-scan').disabled = false;
                document.getElementById('btn-scan').classList.remove('opacity-50');
                document.getElementById('status-pill').textContent = 'Ошибка';
            });
        }

        function renderTable() {
            const tbody = document.getElementById('results-tbody');
            const onlyAnti = document.getElementById('filter-antigravity').checked;

            const filtered = onlyAnti ? allResults.filter(r => r.alive && r.ai?.antigravity?.ok) : allResults;
            document.getElementById('count-total').textContent = filtered.length;

            if (filtered.length === 0) {
                tbody.innerHTML = \`<tr><td colspan="9" class="p-8 text-center text-slate-500">\${allResults.length > 0 ? 'Нет серверов, подходящих под фильтр Antigravity.' : 'Ожидание результатов...'}</td></tr>\`;
                return;
            }

            tbody.innerHTML = filtered.map((r, idx) => {
                let badgeClass = 'badge-red';
                let badgeText = '❌ Не годен';
                if (!r.alive) {
                    badgeText = '💀 Оффлайн';
                } else if (r.score >= 3) {
                    badgeClass = 'badge-green';
                    badgeText = '⭐ ТОП ДЛЯ ИИ';
                } else if (r.ai?.antigravity?.ok) {
                    badgeClass = 'badge-green';
                    badgeText = '🟢 Antigravity OK';
                } else if (r.score >= 1) {
                    badgeClass = 'badge-yellow';
                    badgeText = '⚠️ Частично';
                }

                const antiBadge = r.ai?.antigravity?.ok ? 
                    \`<span class="badge-green px-2 py-0.5 rounded text-[11px] font-medium">✓ Доступен (\${r.ai.antigravity.latency}ms)</span>\` : 
                    \`<span class="badge-red px-2 py-0.5 rounded text-[11px]">✗ Блок (\${r.ai?.antigravity?.status || 'Err'})</span>\`;

                const openaiBadge = r.ai?.openai?.ok ? 
                    \`<span class="badge-green px-2 py-0.5 rounded text-[11px] font-medium">✓ OK (\${r.ai.openai.latency}ms)</span>\` : 
                    \`<span class="badge-red px-2 py-0.5 rounded text-[11px]">✗ 403 / CF</span>\`;

                const claudeBadge = r.ai?.claude?.ok ? 
                    \`<span class="badge-green px-2 py-0.5 rounded text-[11px] font-medium">✓ OK (\${r.ai.claude.latency}ms)</span>\` : 
                    \`<span class="badge-red px-2 py-0.5 rounded text-[11px]">✗ 403 Бан</span>\`;

                const ispInfo = r.alive ? \`<div>\${r.country} (\${r.city || '—'})</div><div class="text-[11px] text-slate-400">\${r.isp}</div>\` : '<span class="text-slate-500">—</span>';
                const pingText = r.alive ? \`\${r.latencyMs} ms\` : '—';

                return \`
                    <tr class="hover:bg-slate-800/30 transition">
                        <td class="p-3 text-slate-500">\${idx + 1}</td>
                        <td class="p-3"><span class="\${badgeClass} px-2.5 py-1 rounded-full text-[11px] font-medium">\${badgeText}</span></td>
                        <td class="p-3 font-medium text-slate-200">
                            <div class="max-w-[200px] truncate" title="\${r.name}">\${r.name}</div>
                            <div class="text-[10px] text-slate-400">\${r.protocol.toUpperCase()} • \${r.host}</div>
                        </td>
                        <td class="p-3">\${ispInfo}</td>
                        <td class="p-3 font-mono text-slate-300">\${pingText}</td>
                        <td class="p-3">\${r.alive ? antiBadge : '—'}</td>
                        <td class="p-3">\${r.alive ? openaiBadge : '—'}</td>
                        <td class="p-3">\${r.alive ? claudeBadge : '—'}</td>
                        <td class="p-3 text-right">
                            <button onclick="copyLink('\${encodeURIComponent(r.rawLink)}')" class="bg-slate-700 hover:bg-slate-600 text-slate-200 text-xs px-2.5 py-1 rounded transition">
                                📋 Копировать
                            </button>
                        </td>
                    </tr>
                \`;
            }).join('');
        }

        function applyFilter() {
            renderTable();
        }

        function copyLink(encoded) {
            const raw = decodeURIComponent(encoded);
            navigator.clipboard.writeText(raw);
            alert('Ссылка сервера скопирована в буфер обмена!');
        }

        function exportTopLinks() {
            const top = allResults.filter(r => r.alive && (r.ai?.antigravity?.ok || r.score >= 2)).map(r => r.rawLink);
            if (top.length === 0) {
                alert('Нет подходящих серверов для экспорта.');
                return;
            }
            navigator.clipboard.writeText(top.join('\\n'));
            alert(\`Скопировано \${top.length} лучших серверов в буфер обмена!\`);
        }

        function exportAllLinks() {
            const links = allResults.map(r => r.rawLink).filter(Boolean);
            if (links.length === 0) return;
            navigator.clipboard.writeText(links.join('\\n'));
            alert(\`Скопировано \${links.length} VLESS-ссылок в буфер обмена!\`);
        }

        // Auto-load latest saved scan results & saved HWID on page open
        (async function loadLastResults() {
            try {
                const savedHwid = localStorage.getItem('ai_vpn_checker_hwid');
                if (savedHwid) document.getElementById('hwid-input').value = savedHwid;
            } catch {}
            try {
                const netResp = await fetch('/api/netinfo');
                if (netResp.ok) {
                    const net = await netResp.json();
                    const lbl = document.getElementById('direct-iface-label');
                    if (net.directInterface) {
                        lbl.textContent = '(' + net.directInterface.name + ' · ' + net.directInterface.ip + ')';
                    } else {
                        lbl.textContent = '(физический адаптер не найден)';
                        lbl.className = 'text-xs text-amber-400';
                    }
                }
            } catch {}
            try {
                const resp = await fetch('/api/results');
                if (!resp.ok) return;
                const saved = await resp.json();
                if (Array.isArray(saved) && saved.length > 0) {
                    allResults = saved;
                    allResults.sort((a, b) => (b.score - a.score) || ((a.latencyMs || 99999) - (b.latencyMs || 99999)));
                    renderTable();
                    document.getElementById('status-pill').textContent = 'Загружен последний скан (' + saved.length + ')';
                    document.getElementById('status-pill').className = 'text-xs px-3 py-1.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-700';
                    document.getElementById('btn-export').style.display = 'inline-block';
                    document.getElementById('btn-export-all').style.display = 'inline-block';
                }
            } catch {}
        })();
    </script>
</body>
</html>`;
}

function portFreeHint(port) {
    if (process.platform === 'win32') {
        return `netstat -ano | findstr :${port} (найдите PID) и затем taskkill /PID <PID> /F`;
    }
    return `lsof -i :${port} (найдите PID) и затем kill <PID>`;
}

function startWebServer(port = 3333) {
    const server = http.createServer(async (req, res) => {
        const url = new URL(req.url, `http://localhost:${port}`);

        if (url.pathname === '/') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            res.end(getHtml());
            return;
        }

        if (url.pathname === '/api/netinfo') {
            const directInterface = detectPhysicalInterface(true);
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ directInterface }));
            return;
        }

        if (url.pathname === '/api/results') {
            const resPath = path.join(__dirname, 'results.json');
            if (fs.existsSync(resPath)) {
                res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(fs.readFileSync(resPath, 'utf-8'));
            } else {
                res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end('[]');
            }
            return;
        }

        if (url.pathname === '/api/prepare' && req.method === 'POST') {
            let body = '';
            req.on('data', chunk => { body += chunk; });
            req.on('end', () => {
                const jobId = crypto.randomBytes(8).toString('hex');
                let payload = { data: body, hwid: '', userAgent: 'v2rayN/7.0', bypassVpn: true };
                try {
                    const parsed = JSON.parse(body);
                    if (parsed && typeof parsed === 'object' && 'data' in parsed) {
                        payload = {
                            data: String(parsed.data || ''),
                            hwid: String(parsed.hwid || ''),
                            userAgent: String(parsed.userAgent || 'v2rayN/7.0'),
                            bypassVpn: parsed.bypassVpn !== false
                        };
                    }
                } catch {}
                pendingJobs.set(jobId, payload);
                setTimeout(() => pendingJobs.delete(jobId), 5 * 60 * 1000);
                res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
                res.end(JSON.stringify({ jobId }));
            });
            return;
        }

        if (url.pathname === '/api/scan') {
            res.writeHead(200, {
                'Content-Type': 'text/event-stream',
                'Cache-Control': 'no-cache',
                'Connection': 'keep-alive'
            });

            const jobId = url.searchParams.get('job') || '';
            const job = (jobId && pendingJobs.has(jobId)) ? pendingJobs.get(jobId) : { data: url.searchParams.get('data') || '', hwid: '', userAgent: 'v2rayN/7.0', bypassVpn: true };
            if (jobId) pendingJobs.delete(jobId);
            const directInterface = job.bypassVpn !== false ? detectPhysicalInterface(true) : null;
            const nodes = await expandInput(job.data, { hwid: job.hwid, userAgent: job.userAgent });

            if (nodes.length === 0) {
                const warnMsg = (nodes.warnings && nodes.warnings.length > 0)
                    ? `Сервер подписки ответил: ${nodes.warnings.join(' | ')}`
                    : 'Не найдено ни одной рабочей ссылки (если подписка требует HWID — укажи свой HWID в поле выше).';
                res.write(`event: scan_error\ndata: ${JSON.stringify({ error: warnMsg })}\n\n`);
                res.end();
                return;
            }

            const CONCURRENCY = 4;
            let completed = 0;
            let nextIdx = 0;
            const collected = [];

            const workers = Array(CONCURRENCY).fill(0).map(async (_, workerId) => {
                while (nextIdx < nodes.length) {
                    const current = nextIdx++;
                    const node = nodes[current];
                    const testPort = 25100 + workerId * 5;

                    res.write(`event: progress\ndata: ${JSON.stringify({ current: completed + 1, total: nodes.length, name: node.name })}\n\n`);
                    const result = await testSingleNode(node, testPort, { bypassVpn: job.bypassVpn !== false, directInterface });
                    completed++;
                    collected.push(result);
                    res.write(`event: result\ndata: ${JSON.stringify(result)}\n\n`);
                }
            });

            await Promise.all(workers);

            try {
                collected.sort((a, b) => (b.score - a.score) || ((a.latencyMs || 99999) - (b.latencyMs || 99999)));
                fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(collected, null, 2), 'utf-8');
                const good = collected.filter(r => r.alive && r.ai && r.ai.antigravity && r.ai.antigravity.ok);
                fs.writeFileSync(path.join(__dirname, 'working_for_antigravity.txt'), good.map(r => r.rawLink).join('\n') + (good.length ? '\n' : ''), 'utf-8');
            } catch {}

            res.write('event: done\ndata: {}\n\n');
            res.end();
            return;
        }

        res.writeHead(404);
        res.end('Not found');
    });

    server.on('error', (err) => {
        if (err.code === 'EADDRINUSE') {
            const altPort = port < 65535 ? port + 1 : port - 1;
            console.error(`\n[!] Порт ${port} уже занят.`);
            console.error(`    Скорее всего сканер уже запущен, откройте готовый интерфейс: http://localhost:${port}`);
            console.error(`    Другой порт: ${process.platform === 'win32' ? `set PORT=${altPort} && node index.js --web` : `PORT=${altPort} node index.js --web`}`);
            console.error(`    Освободить порт: ${portFreeHint(port)}\n`);
            process.exit(1);
        }
        console.error(`\n[!] Не удалось запустить Web UI на порту ${port}: ${err.message}\n`);
        process.exit(1);
    });

    server.listen(port, () => {
        console.log(`\n======================================================`);
        console.log(`  AI VPN Scanner Web UI запущен!`);
        console.log(`  Открой в браузере: http://localhost:${port}`);
        console.log(`======================================================\n`);
    });

    return server;
}

module.exports = { startWebServer };
