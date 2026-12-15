'use strict';

const $ = id => document.getElementById(id);
const paths = {
    sun: 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1M17 12a5 5 0 1 0-10 0 5 5 0 1 0 10 0',
    moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
    settings: 'M10 3h4l.7 2.4 2 .9 2.3-1 2 3.5-2 2v2.4l2 2-2 3.5-2.3-1-2 .9L14 21h-4l-.7-2.4-2-.9-2.3 1-2-3.5 2-2v-2.4l-2-2 2-3.5 2.3 1 2-.9Z M15 12a3 3 0 1 0-6 0 3 3 0 1 0 6 0',
    clipboard: 'M9 5H5v16h14V5h-4M9 3h6v4H9Z M9 12h6m-6 4h4',
    file: 'M3 19V5h7l2 3h9v11Z M3 11h18',
    copy: 'M8 8h13v13H8Z M4 16H3V3h13v1',
    download: 'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
    search: 'M17 10a7 7 0 1 0-14 0 7 7 0 1 0 14 0M15 15l6 6',
    reset: 'M3 4v6h6M3 10a9 9 0 1 1 2 8',
    play: 'M6 4l13 8-13 8Z', stop: 'M5 5h14v14H5Z', pause: 'M8 5v14m8-14v14',
    x: 'M6 6l12 12M6 18 18 6', down: 'M5 9l7 7 7-7', up: 'M5 15l7-7 7 7'
};
function icon(name) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', paths[name]);
    const attrs = { viewBox: '0 0 24 24', width: 17, height: 17, stroke: 'currentColor',
        'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round',
        'aria-hidden': true, fill: ['play', 'stop'].includes(name) ? 'currentColor' : 'none' };
    for (const [k,v] of Object.entries(attrs)) svg.setAttribute(k, v);
    svg.append(path);
    return svg;
}
function el(tag, text = '', cls = '') {
    const e = document.createElement(tag);
    e.textContent = text;
    e.className = cls;
    return e;
}
document.querySelectorAll('[data-icon]').forEach(e => e.prepend(icon(e.dataset.icon)));
document.querySelectorAll('[data-close]').forEach(e => e.onclick = () => e.closest('dialog').close());

let toastTimer;
function notify(text) {
    $('toast').textContent = text;
    $('toast').hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => $('toast').hidden = true, 3500);
}
function warn(text = '') {
    $('warning').textContent = text;
    $('warning').hidden = !text;
}
function read(key) {
    try { return localStorage.getItem(key); } catch { return null; }
}
function persist(key, value) {
    try {
        if (value) localStorage.setItem(key, value);
        else localStorage.removeItem(key);
    } catch { notify('Не удалось сохранить настройки браузера'); }
}
function theme(mode) {
    document.documentElement.dataset.theme = mode;
    $('theme').replaceChildren(icon(mode === 'dark' ? 'sun' : 'moon'));
}
theme(read('theme') || 'dark');
$('theme').onclick = () => {
    const mode = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    theme(mode);
    persist('theme', mode);
};
$('direct').checked = read('direct') !== 'off';
$('direct').onchange = () => persist('direct', $('direct').checked ? 'on' : 'off');
const hwidKey = 'ai_vpn_checker_hwid';
let hwid = read(hwidKey) || '';
let userAgent = read('ua') || 'v2rayN/7.0';
let issues = [];
const otherHost = { '127.0.0.1': 'localhost', localhost: '127.0.0.1' }[location.hostname];
if (otherHost) {
    const other = new URL('/', location.origin);
    other.hostname = otherHost;
    $('otherOrigin').href = other.href;
    $('otherOrigin').textContent = 'Открыть приложение на ' + other.host;
    $('originNote').hidden = false;
}
$('subscription').onclick = $('health').onclick = $('settings').onclick = () => {
    $('hwid').value = hwid;
    $('remember').checked = !!read(hwidKey);
    $('ua').value = userAgent;
    $('prefs').showModal();
};
$('options').onsubmit = event => {
    event.preventDefault();
    hwid = $('hwid').value.trim();
    userAgent = $('ua').value;
    $('prefs').close();
    persist('ua', userAgent);
    persist(hwidKey, $('remember').checked ? hwid : '');
    updateSource();
    notify('Настройки применены');
};
function updateSource() {
    const text = $('links').value;
    $('clear').hidden = !text;
    $('subscription').hidden = !/^\s*https?:\/\//im.test(text);
    $('subscription').textContent = 'Настройки подписки · ' + (hwid ? 'HWID указан' : 'HWID не указан');
}
$('links').oninput = updateSource;
updateSource();
function addText(value) {
    const current = $('links').value.trim();
    if (current && value.trim() && [current, value.trim()].some(v => v.startsWith('[') || v.startsWith('{'))) {
        notify('Для загрузки JSON сначала очистите список');
        return;
    }
    $('links').value = [current, value.trim()].filter(Boolean).join('\n');
    $('links').oninput();
}
$('clear').onclick = () => { $('links').value = ''; $('links').oninput(); };
$('paste').onclick = async () => {
    try { addText(await navigator.clipboard.readText()); }
    catch { notify('Вставьте ссылки вручную через Ctrl+V'); }
};
$('file').onclick = () => $('upload').click();
$('upload').onchange = async () => {
    const file = $('upload').files[0];
    if (!file) return;
    try { addText(await file.text()); } catch { notify('Не удалось прочитать файл'); }
    $('upload').value = '';
};

const services = ['antigravity', 'openai', 'claude'];
const labels = ['Antigravity', 'ChatGPT', 'Claude'];
let rows = [], visible = [], total = 0, page = 0;
let sort = 'score', direction = -1;
const expanded = new Set();
const pageSize = 50;
const collator = new Intl.Collator('ru', { numeric: true, sensitivity: 'base' });
function updateStats() {
    const done = rows.length;
    const percent = total ? Math.floor(100 * done / total) : 0;
    const online = rows.filter(r => r.alive).length;
    $('percent').textContent = percent + '%';
    $('arc').setAttribute('stroke-dashoffset', 100 - percent);
    $('total').textContent = total;
    $('online').textContent = online;
    $('failed').textContent = done - online;
    $('left').textContent = total - done;
    $('progress').textContent = total ? 'Проверено ' + done + ' из ' + total : 'Добавьте серверы для проверки';
}
function updateSelect(key) {
    const select = $(key);
    const previous = select.value;
    const options = [...new Set(rows.map(r => r[key]).filter(Boolean))].sort(collator.compare);
    select.replaceChildren(select.options[0], ...options.map(v => new Option(key === 'protocol' ? v.toUpperCase() : v, v)));
    select.value = options.includes(previous) ? previous : '';
}
let report = duplicateReport([]);
let matchMode = '';
const matchButtons = document.querySelectorAll('[data-match]');
const hints = {
    exact: 'Одинаковые параметры проверки объединены в одну строку. Нажмите на метку, чтобы увидеть исходные названия.',
    endpoint: 'Совпали адрес и порт подключения. Параметры конфигураций различаются.',
    exit: 'Через один IP могут выходить разные серверы. Страна в таблице определена по IP, страна в названии указана провайдером.'
};
function showMatches() {
    $('duplicates').hidden = !rows.length;
    for (const btn of matchButtons) {
        const mode = btn.dataset.match;
        const count = mode === 'exact' ? report.exact.length : report[mode].size;
        $(mode + 'Count').textContent = count;
        btn.disabled = !count;
        btn.setAttribute('aria-pressed', mode === matchMode);
    }
    const summary = rows.some(r => !r.occurrences)
        ? 'Старый отчёт не содержит исходных названий. Для поиска копий заново загрузите подписку. '
        : report.copies ? 'Объединено повторных записей — ' + report.copies + '. ' : '';
    $('matchHint').textContent = summary + (hints[matchMode] ||
        'Числа показывают количество групп во всём отчёте. Общий адрес или IP не доказывает, что сервер один.');
}
for (const btn of matchButtons) {
    btn.onclick = () => {
        matchMode = matchMode === btn.dataset.match ? '' : btn.dataset.match;
        page = 0;
        render();
    };
}
function matchKey(row) {
    if (matchMode === 'endpoint') return endpointKey(row);
    if (matchMode === 'exit') return exitKey(row);
    return '';
}
function matches(r) {
    if (matchMode === 'exact' && !(r.occurrences > 1)) return false;
    if (matchMode && matchMode !== 'exact' && !report[matchMode].has(matchKey(r))) return false;
    const q = $('search').value.trim().toLowerCase();
    if (q && ![r.name, ...(r.aliases || []), r.host, r.ip, endpointKey(r)]
        .some(value => value && value.toLowerCase().includes(q))) return false;
    if (['country', 'protocol'].some(key => $(key).value && $(key).value !== r[key])) return false;
    switch ($('status').value) {
        case 'up': return r.alive;
        case 'down': return !r.alive;
        case 'anti': return r.ai?.antigravity?.ok;
        case 'all': return services.every(k => r.ai?.[k]?.ok);
        case '': return true;
        default: return r.ai?.[$('status').value]?.ok;
    }
}
function compare(a, b) {
    if (matchMode === 'endpoint' || matchMode === 'exit') {
        const groupOrder = collator.compare(matchKey(a), matchKey(b));
        if (groupOrder) return groupOrder;
    }
    const value = r => services.includes(sort) ? Number(r.ai?.[sort]?.ok ?? -1)
        : sort === 'score' ? (r.alive ? r.score || 0 : -1) : r[sort];
    const x = value(a), y = value(b);
    if (x == null || y == null) return Number(x == null) - Number(y == null);
    const diff = typeof x === 'string' ? collator.compare(x, y) : x - y;
    return diff * direction || (a.latencyMs ?? Infinity) - (b.latencyMs ?? Infinity);
}
function serviceText(site) {
    if (!site) return '—';
    return site.status + (site.latency == null ? '' : ' · ' + site.latency + ' мс');
}
function action(name, title, cb) {
    const btn = el('button', '', 'icon');
    btn.title = title;
    btn.setAttribute('aria-label', title);
    btn.append(icon(name));
    btn.onclick = cb;
    return btn;
}
function renderRow(r, body) {
    const tr = el('tr');
    function cell(text, label) {
        const td = el('td', text);
        if (label) td.dataset.label = label;
        tr.append(td);
        return td;
    }
    const server = cell('');
    server.append(el('strong', r.name), el('small', r.protocol.toUpperCase() + ' · ' + r.host));
    const address = endpointKey(r);
    const exit = exitKey(r);
    const byAddress = report.endpoint.get(address);
    const byExit = report.exit.get(exit);
    function tag(text) {
        const button = el('button', text, 'matchTag');
        button.onclick = () => toggle.click();
        server.append(button);
    }
    if (r.occurrences > 1) tag('Одна конфигурация ×' + r.occurrences);
    if (byAddress) tag('Адрес ×' + byAddress.length);
    if (byExit) tag('IP ×' + byExit.length);
    if (matchMode === 'exit') server.append(el('small', exit));
    if (matchMode === 'endpoint') server.append(el('small', address));
    cell(r.country || '—', 'Страна').append(el('small', r.city || ''));
    cell(r.latencyMs ?? '—', 'HTTP, мс');
    services.forEach((key, index) => {
        const item = r.ai?.[key];
        const td = cell('', labels[index]);
        if (!item) { td.textContent = '—'; return; }
        const status = item.status || 'Нет данных';
        let text = item.ok ? '✓ OK' : status;
        if (!item.ok && key === 'antigravity' && 'apiCode' in item) {
            const code = [200, 400].includes(item.apiCode) ? item.geminiCode : item.apiCode;
            text = status.includes('капча') ? 'Капча' : code ? 'HTTP ' + code : 'Нет ответа';
        }
        const badge = el('span', text, 'badge ' + (item.ok ? 'green' : 'amber'));
        badge.title = serviceText(item);
        td.append(badge);
    });
    cell(r.alive ? (r.score || 0) + '/4' : '—', 'Балл');
    const actions = el('div', '', 'actions');
    const open = expanded.has(r);
    const toggle = action(open ? 'up' : 'down', open ? 'Свернуть' : 'Подробности', () => {
        if (open) expanded.delete(r); else expanded.add(r);
        render();
    });
    toggle.setAttribute('aria-expanded', open);
    const link = action('copy', 'Скопировать ссылку', () => copy([r]));
    link.disabled = !r.rawLink;
    actions.append(link, toggle);
    cell('').append(actions);
    body.append(tr);
    if (open) {
        const extra = el('tr', '', 'details');
        const td = el('td');
        td.colSpan = 8;
        if (r.occurrences > 1) {
            td.append(el('div', 'Одинаковые настройки (' + r.occurrences + ' записей) — ' +
                [r.name, ...(r.aliases || [])].join(' · '), 'matchDetail'));
        }
        for (const [group, label] of [[byAddress, 'Адрес и порт ' + address], [byExit, 'Выходной IP ' + exit]]) {
            if (!group) continue;
            const others = group.filter(item => item !== r).map(item =>
                [item.name, ...(item.aliases || [])].join(' / ') + ' (' + endpointKey(item) + ')');
            td.append(el('div', label + ' — совпадение с «' + others.join('», «') + '»', 'matchDetail'));
        }
        td.append(el('div', [address, exit && 'Выходной IP ' + exit, r.isp, r.asn].filter(Boolean).join(' · ')));
        if (r.error || r.geoError) td.append(el('div', [r.error, r.geoError].filter(Boolean).join(' · '), 'amber'));
        if (r.ai) services.forEach((key, i) => td.append(el('div', labels[i] + ' — ' + serviceText(r.ai[key]))));
        extra.append(td);
        body.append(extra);
    }
}
function best() {
    return visible.filter(r => r.alive && (r.ai?.antigravity?.ok || r.score >= 2));
}
function render() {
    showMatches();
    visible = rows.filter(matches).sort(compare);
    const count = visible.length;
    page = Math.max(0, Math.min(page, Math.ceil(count / pageSize) - 1));
    const from = page * pageSize;
    $('count').textContent = count === rows.length ? count : count + ' из ' + rows.length;
    $('empty').hidden = count > 0;
    $('emptyTitle').textContent = rows.length ? 'Совпадений нет' : 'Здесь появятся результаты';
    $('emptyHint').textContent = rows.length ? 'Измените запрос или сбросьте фильтры' : 'Во время проверки таблица обновляется автоматически';
    $('paging').hidden = count <= pageSize;
    $('prev').disabled = page === 0;
    $('next').disabled = from + pageSize >= count;
    $('range').textContent = (from + 1) + '–' + Math.min(from + pageSize, count) + ' из ' + count;
    $('export').disabled = !count;
    $('top').disabled = !best().length;
    for (const btn of document.querySelectorAll('[data-sort]')) {
        btn.parentNode.setAttribute('aria-sort', btn.dataset.sort === sort ? (direction === 1 ? 'ascending' : 'descending') : 'none');
    }
    const body = document.createDocumentFragment();
    visible.slice(from, from + pageSize).forEach(r => renderRow(r, body));
    $('rows').replaceChildren(body);
}
function refresh() {
    report = duplicateReport(rows);
    updateStats();
    updateSelect('country');
    updateSelect('protocol');
    render();
}
function reset() {
    matchMode = '';
    for (const key of ['search','country','protocol','status']) $(key).value = '';
    page = 0;
    render();
}
$('reset').onclick = reset;
$('prev').onclick = () => { page--; render(); };
$('next').onclick = () => { page++; render(); };
for (const key of ['search','country','protocol','status']) $(key).oninput = () => { page = 0; render(); };
for (const btn of document.querySelectorAll('[data-sort]')) {
    btn.onclick = () => {
        const key = btn.dataset.sort;
        direction = sort === key ? -direction : services.includes(key) || key === 'score' ? -1 : 1;
        sort = key;
        page = 0;
        render();
    };
}

async function copy(items) {
    const links = items.map(r => r.rawLink).filter(Boolean);
    try {
        await navigator.clipboard.writeText(links.join('\n'));
        notify('Скопировано ссылок — ' + links.length);
    } catch { notify('Нет доступа к буферу обмена'); }
}
let exportRows = [];
$('top').onclick = () => copy(best());
$('export').onclick = () => {
    exportRows = visible.slice();
    $('exportCount').textContent = 'Строк с учётом фильтров — ' + exportRows.length;
    $('download').showModal();
};
$('copyAll').onclick = () => { $('download').close(); copy(exportRows); };
$('csv').onclick = () => {
    function quote(value) {
        const s = String(value ?? '').replace(/"/g, '""');
        return '"' + (/^\s*[=+@-]/.test(s) ? "'" : '') + s + '"';
    }
    const data = [['Сервер', 'Другие названия', 'Записей', 'Адрес', 'Порт', 'Выходной IP', 'Протокол', 'Страна', 'HTTP, мс', ...labels, 'Балл', 'Диагностика'],
        ...exportRows.map(r => [r.name, (r.aliases || []).join(' | '), r.occurrences ?? '', r.host, r.port,
            exitKey(r), r.protocol, r.country, r.latencyMs,
            ...services.map(k => r.ai?.[k]?.status), r.score, r.error || r.geoError])];
    const csv = data.map(fields => fields.map(quote).join(';')).join('\r\n');
    downloadFile('ai-vpn-report.csv', new Blob(['\uFEFF', csv], { type: 'text/csv;charset=utf-8' }));
    $('download').close();
};
$('config').onclick = () => {
    const xrayPath = $('path').value.trim();
    if (!xrayPath) { $('path').focus(); return; }
    const config = { xrayPath, concurrency: Number($('workers').value) };
    downloadFile('config.json', new Blob([JSON.stringify(config, null, 2)], { type: 'application/json' }));
};
function downloadFile(filename, blob) {
    const a = el('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

let job = null;
let paused = false;
function busy(active) {
    $('start').hidden = active;
    $('controls').hidden = !active;
    for (const key of ['links','paste','clear','file','direct','subscription']) $(key).disabled = active;
    $('pause').disabled = $('stop').disabled = true;
    paused = false;
    $('pause').replaceChildren(icon('pause'), 'Пауза');
}
async function post(route, data) {
    const response = await fetch('/api/' + route, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data)
    });
    if (!response.ok) throw new Error((await response.json()).error);
    return response;
}
async function control(action) {
    const id = job;
    $('pause').disabled = $('stop').disabled = true;
    try {
        await post('control', { id, action });
        if (job !== id) return;
        if (action === 'stop') { $('state').textContent = 'Останавливаем…'; return; }
        paused = action === 'pause';
        $('pause').replaceChildren(icon(paused ? 'play' : 'pause'), paused ? 'Продолжить' : 'Пауза');
        $('state').textContent = paused ? 'На паузе' : 'Проверка';
    } catch (e) { if (job === id) notify(e.message); }
    if (job === id) $('pause').disabled = $('stop').disabled = false;
}
$('pause').onclick = () => control(paused ? 'resume' : 'pause');
$('stop').onclick = () => control('stop');

async function stream(response, receive) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
        const { done, value } = await reader.read();
        if (done) return;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop();
        for (const line of lines) if (line) receive(JSON.parse(line));
    }
}

$('start').onclick = async () => {
    const data = $('links').value.trim();
    if (!data) { $('links').focus(); notify('Добавьте ссылки или файл'); return; }
    if (issues.length) { $('settings').click(); return; }
    busy(true);
    warn();
    $('state').textContent = 'Загрузка…';
    let finished = false;
    let frame;
    try {
        const response = await post('scan', { data, hwid, userAgent, bypassVpn: $('direct').checked });
        await stream(response, event => {
            switch (event.type) {
                case 'start':
                    job = event.id;
                    $('stop').disabled = false;
                    break;
                case 'ready':
                    rows = [];
                    expanded.clear();
                    total = event.total;
                    reset();
                    refresh();
                    warn(event.warnings.join('\n'));
                    $('state').textContent = 'Проверка';
                    $('pause').disabled = false;
                    break;
                case 'result':
                    rows.push(event.item);
                    if (!frame) frame = requestAnimationFrame(() => { frame = null; refresh(); });
                    break;
                case 'warning': warn(event.message); break;
                case 'error': throw new Error(event.error);
                case 'done':
                case 'stopped':
                    finished = true;
                    $('state').textContent = event.type === 'done' ? 'Готово' : 'Остановлено';
                    if (event.type === 'stopped') notify('Последний полный отчёт остался на диске');
                    break;
            }
        });
        if (!finished) throw new Error('Связь с приложением прервана');
    } catch (e) {
        warn(e.message);
        $('state').textContent = 'Ошибка';
    } finally {
        job = null;
        busy(false);
        cancelAnimationFrame(frame);
        refresh();
    }
};

async function initialize() {
    $('start').disabled = true;
    try {
        const settings = await (await fetch('/api/settings')).json();
        const { directInterface: net } = settings;
        issues = settings.issues;
        $('workers').value = settings.concurrency;
        $('path').value = settings.xrayPath;
        $('health').textContent = issues.length ? 'Проверить настройки' : 'Готов к работе';
        $('health').className = 'pill ' + (issues.length ? 'amber' : 'green');
        $('version').textContent = 'v' + settings.version;
        $('info').textContent = [...issues, 'Xray — ' + settings.xrayPath,
            'Параллельных проверок — ' + settings.concurrency,
            'Адаптер — ' + (net ? net.name + ' · ' + net.ip : 'не найден')].join('\n');
        const saved = await (await fetch('/api/results')).json();
        if (!Array.isArray(saved)) throw new Error();
        if (saved.length) {
            // Old reports measured the geo lookup. Never present it as service latency.
            rows = saved.map(r => r.latencyMetric === 'http-mean' ? r : { ...r, latencyMs: null });
            total = rows.length;
            $('state').textContent = 'Последний отчёт';
        }
    } catch { warn('Не удалось загрузить настройки или последний отчёт'); }
    $('start').disabled = false;
    refresh();
}
initialize();
