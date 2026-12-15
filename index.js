const fs = require('fs');
const path = require('path');
const { expandInput } = require('./parser');
const { Scan, saveResults } = require('./scan');
const { config, diagnostics } = require('./config');
const { detectPhysicalInterface } = require('./xrayRunner');
const { startWebServer } = require('./webServer');
const { execSync } = require('child_process');

const C = {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    green: '\x1b[32m',
    red: '\x1b[31m',
    yellow: '\x1b[33m',
    blue: '\x1b[34m',
    cyan: '\x1b[36m',
    gray: '\x1b[90m'
};

async function getClipboardText() {
    try {
        const out = execSync('powershell.exe -NoProfile -Command "Get-Clipboard"', { encoding: 'utf-8' });
        return out.trim();
    } catch {
        return '';
    }
}

function resolveWebPort(args) {
    const DEFAULT_PORT = 3333;
    const parse = (value) => {
        const num = Number.parseInt(String(value ?? '').trim(), 10);
        return (Number.isInteger(num) && num >= 1 && num <= 65535) ? num : null;
    };

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--port' || args[i] === '-p') {
            const fromArg = parse(args[i + 1]);
            if (fromArg) return fromArg;
        }
        const inline = /^--port=(.+)$/.exec(args[i]);
        if (inline) {
            const fromInline = parse(inline[1]);
            if (fromInline) return fromInline;
        }
    }

    return parse(process.env.PORT) || DEFAULT_PORT;
}

async function runCli() {
    console.log(`\n${C.bold}${C.cyan}=== AI VPN & Proxy Scanner ===${C.reset}`);
    console.log(`${C.gray}Поиск серверов для Google Antigravity, Gemini, OpenAI и Claude${C.reset}\n`);

    let inputData = '';
    const args = process.argv.slice(2);

    if (args.includes('--web') || args.includes('-w')) {
        startWebServer(resolveWebPort(args));
        return;
    }

    if (args.includes('--clip')) {
        console.log(`${C.yellow}Чтение из буфера обмена Windows...${C.reset}`);
        inputData = await getClipboardText();
    } else if (args.length > 0) {
        inputData = args.join('\n');
    } else {
        const linksFile = path.join(__dirname, 'links.txt');
        if (fs.existsSync(linksFile)) {
            console.log(`${C.yellow}Чтение серверов из файла links.txt...${C.reset}`);
            inputData = fs.readFileSync(linksFile, 'utf-8');
        } else {
            console.log(`${C.yellow}Файл links.txt не найден. Читаю из буфера обмена...${C.reset}`);
            inputData = await getClipboardText();
            if (!inputData) {
                console.log(`${C.red}Ошибка: нет входных данных!${C.reset}`);
                return;
            }
        }
    }

    console.log(`${C.gray}Обработка и загрузка подписок...${C.reset}`);
    const nodes = await expandInput(inputData);
    for (const warning of nodes.warnings) console.warn(warning);

    if (nodes.length === 0) {
        console.log(`${C.red}Не найдено ни одного рабочего сервера! Проверьте ссылки.${C.reset}`);
        return;
    }

    const issues = diagnostics(config);
    if (issues.length) throw new Error(issues.join(' '));
    const directInterface = detectPhysicalInterface(true);
    if (directInterface) console.log('Сетевой интерфейс —', directInterface.name);
    console.log('Конфигураций для проверки —', nodes.length);
    const scan = new Scan();
    const interrupt = () => scan.stop();
    process.once('SIGINT', interrupt);
    const results = await scan.run(nodes, { directInterface }, (row, done, total) => {
        console.log(`[${done}/${total}] ${row.name} — ${row.error || row.country || 'нет геоданных'}`);
    });
    process.removeListener('SIGINT', interrupt);
    if (scan.signal.aborted) {
        console.log('Проверка остановлена. Последний полный отчёт сохранён без изменений.');
        return;
    }
    const label = item => item ? (item.ok ? '✓ ' : '') + item.status : '—';
    console.table(results.map(r => ({
        Сервер: r.name, Страна: r.country || '—', 'HTTP, мс': r.latencyMs ?? '—',
        'Antigravity / Gemini': label(r.ai?.antigravity),
        ChatGPT: label(r.ai?.openai), Claude: label(r.ai?.claude),
        Диагностика: r.error || r.geoError || '—'
    })));
    saveResults(results);
    console.log('Результаты в results.json. Подходящих для Antigravity —',
        results.filter(r => r.ai?.antigravity?.ok).length);
}

runCli().catch(err => {
    console.error(err.message);
    process.exitCode = 1;
});
