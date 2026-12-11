const fs = require('fs');
const path = require('path');
const { expandInput } = require('./parser');
const { testSingleNode, detectPhysicalInterface } = require('./xrayRunner');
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

    if (nodes.length === 0) {
        console.log(`${C.red}Не найдено ни одного рабочего сервера! Проверьте ссылки.${C.reset}`);
        return;
    }

    const phys = detectPhysicalInterface(true);
    if (phys) {
        console.log(`${C.cyan}🔌 Прямой выход мимо VPN: ${phys.name} (${phys.ip})${C.reset}`);
    }
    console.log(`${C.green}Найдено уникальных серверов для проверки: ${nodes.length}${C.reset}`);
    console.log(`${C.gray}Запуск параллельной проверки (4 потока)...${C.reset}\n`);

    const results = new Array(nodes.length);
    let completed = 0;
    let nextIdx = 0;
    const CONCURRENCY = 4;

    const workers = Array(CONCURRENCY).fill(0).map(async (_, workerId) => {
        while (nextIdx < nodes.length) {
            const current = nextIdx++;
            const node = nodes[current];
            const port = 25100 + workerId * 5;

            const res = await testSingleNode(node, port);
            results[current] = res;
            completed++;

            const anti = res.ai?.antigravity?.ok ? `${C.green}✓ Antigravity${C.reset}` : `${C.red}✗ Antigravity${C.reset}`;
            const oai = res.ai?.openai?.ok ? `${C.green}✓ ChatGPT${C.reset}` : `${C.red}✗ ChatGPT${C.reset}`;
            const claude = res.ai?.claude?.ok ? `${C.green}✓ Claude${C.reset}` : `${C.red}✗ Claude${C.reset}`;
            const statusStr = res.alive ? `${res.latencyMs}ms | ${res.country} (${res.isp}) | ${anti} | ${oai} | ${claude}` : `${C.red}ОФФЛАЙН (${res.error || 'Ошибка'})${C.reset}`;

            console.log(`${C.gray}[${completed}/${nodes.length}]${C.reset} ${C.bold}${node.name}${C.reset} (${node.host}) -> ${statusStr}`);
        }
    });

    await Promise.all(workers);

    // Sort: score desc, then latency asc
    results.sort((a, b) => (b.score - a.score) || (a.latencyMs - b.latencyMs));

    // Print Final Table
    console.log(`\n${C.bold}=== СВОДНЫЙ РЕЗУЛЬТАТ ===${C.reset}`);
    console.log(`${'#'.padEnd(3)} | ${'Рейтинг'.padEnd(16)} | ${'Сервер'.padEnd(25)} | ${'Пинг'.padEnd(7)} | ${'Локация'.padEnd(18)} | ${'Antigravity'.padEnd(14)} | ${'ChatGPT'.padEnd(10)} | ${'Claude'.padEnd(10)}`);
    console.log('-'.repeat(115));

    results.forEach((r, idx) => {
        const num = String(idx + 1).padEnd(3);
        let badge = `${C.red}❌ Не годен${C.reset}`.padEnd(24);
        if (!r.alive) badge = `${C.gray}💀 Оффлайн${C.reset}`.padEnd(24);
        else if (r.score >= 3) badge = `${C.green}⭐ ТОП ДЛЯ ИИ${C.reset}`.padEnd(24);
        else if (r.ai?.antigravity?.ok) badge = `${C.green}🟢 Antigravity OK${C.reset}`.padEnd(24);
        else if (r.score >= 1) badge = `${C.yellow}⚠️ Частично${C.reset}`.padEnd(24);

        const srvName = (r.name.length > 23 ? r.name.slice(0, 20) + '...' : r.name).padEnd(25);
        const ping = (r.alive ? `${r.latencyMs}ms` : '—').padEnd(7);
        const loc = (r.alive ? `${r.country}`.slice(0, 16) : '—').padEnd(18);

        const antiStr = r.ai?.antigravity?.ok ? `${C.green}✓ Доступен${C.reset}` : `${C.red}✗ Блок${C.reset}`;
        const oaiStr = r.ai?.openai?.ok ? `${C.green}✓ OK${C.reset}` : `${C.red}✗ Блок${C.reset}`;
        const claudeStr = r.ai?.claude?.ok ? `${C.green}✓ OK${C.reset}` : `${C.red}✗ 403${C.reset}`;

        console.log(`${num} | ${badge} | ${srvName} | ${ping} | ${loc} | ${antiStr.padEnd(22)} | ${oaiStr.padEnd(18)} | ${claudeStr.padEnd(18)}`);
    });

    console.log('-'.repeat(115));

    fs.writeFileSync(path.join(__dirname, 'results.json'), JSON.stringify(results, null, 2));

    const topAntiLinks = results.filter(r => r.alive && r.ai?.antigravity?.ok).map(r => r.rawLink);
    if (topAntiLinks.length > 0) {
        fs.writeFileSync(path.join(__dirname, 'working_for_antigravity.txt'), topAntiLinks.join('\n'));
        console.log(`\n${C.green}${C.bold}🎉 Найдено ${topAntiLinks.length} серверов, на которых работает Antigravity!${C.reset}`);
        console.log(`Они сохранены в файл: ${C.cyan}working_for_antigravity.txt${C.reset}`);
    } else {
        console.log(`\n${C.yellow}⚠️ Ни один из проверенных серверов не прошёл проверку для Antigravity.${C.reset}`);
    }
}

runCli().catch(console.error);
