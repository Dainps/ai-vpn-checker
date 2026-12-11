#!/usr/bin/env node
// Поиск дублей в списке прокси-узлов.
//
// Использование:
//   node dupes.js [файл]      (по умолчанию links.txt)
//
// В файле могут быть как готовые ссылки (vless://, vmess://, trojan://, ss://),
// так и URL подписок: они будут скачаны и разобраны.
//
// Уровни сравнения:
//   1. endpoint  host:port                    (адрес сервера)
//   2. узел      endpoint + uuid/пароль       (один и тот же вход на сервер)
//   3. клон      полное совпадение параметров (включая REALITY pbk/sid, sni, path)

const fs = require('fs');
const path = require('path');
const { parseLink, fetchSubscription } = require('./parser');

const file = process.argv[2] || path.join(__dirname, 'links.txt');

function keyIdentity(n) {
    return `${n.endpoint}|${n.uuid || n.password || ''}`;
}

function keyClone(n) {
    return `${keyIdentity(n)}|${JSON.stringify(n.streamSettings)}`;
}

async function collect(text) {
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const nodes = [];
    const errors = [];

    for (const line of lines) {
        if (/^https?:\/\//i.test(line)) {
            try {
                const sub = await fetchSubscription(line);
                const inner = sub.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
                for (const l of inner) {
                    const n = parseLink(l);
                    if (n) nodes.push(n);
                }
                if (inner.length === 1 && inner[0].includes('0.0.0.0:1')) {
                    errors.push({ url: line, reason: 'сервер вернул только заглушку (требуется HWID)' });
                }
            } catch (e) {
                errors.push({ url: line, reason: e.message });
            }
        } else {
            const n = parseLink(line);
            if (n) nodes.push(n);
        }
    }

    for (const n of nodes) n.endpoint = `${n.host}:${n.port}`.toLowerCase();
    return { nodes, errors };
}

function group(nodes, keyFn) {
    const map = new Map();
    for (const n of nodes) {
        const k = keyFn(n);
        if (!map.has(k)) map.set(k, []);
        map.get(k).push(n);
    }
    return map;
}

function printGroups(title, map, nodesCount) {
    const dups = [...map.entries()].filter(([, v]) => v.length > 1).sort((a, b) => b[1].length - a[1].length);
    console.log(`\n${title}: групп ${map.size}, из них с дублями ${dups.length}`);
    for (const [k, v] of dups.slice(0, 15)) {
        console.log(`  x${v.length}  ${k.split('|')[0]}`);
        for (const n of v.slice(0, 6)) console.log(`        ${n.name}`);
        if (v.length > 6) console.log(`        ... ещё ${v.length - 6}`);
    }
    return dups.length;
}

(async () => {
    if (!fs.existsSync(file)) {
        console.error(`Файл не найден: ${file}`);
        process.exit(1);
    }
    const { nodes, errors } = await collect(fs.readFileSync(file, 'utf8'));

    console.log(`Источник: ${file}`);
    console.log(`Разобрано узлов: ${nodes.length}`);
    for (const e of errors) console.log(`  ошибка: ${e.url} -> ${e.reason}`);

    if (nodes.length === 0) {
        console.log('\nУзлов нет, анализировать нечего.');
        process.exit(0);
    }

    const byEndpoint = group(nodes, n => n.endpoint);
    const byNode = group(nodes, keyIdentity);
    const byClone = group(nodes, keyClone);

    printGroups('Одинаковые адреса (host:port)', byEndpoint, nodes.length);
    printGroups('Одинаковые входы (адрес + uuid/пароль)', byNode, nodes.length);
    printGroups('Полные клоны (все параметры совпадают)', byClone, nodes.length);

    console.log('\nИтого:');
    console.log(`  строк в списке:           ${nodes.length}`);
    console.log(`  уникальных серверов:      ${byEndpoint.size}`);
    console.log(`  уникальных конфигураций:  ${byNode.size}`);
    console.log(`  полностью идентичных:     ${byClone.size}`);

    const unique = byEndpoint.size;
    if (unique === 1) {
        console.log(`\nВердикт: все ${nodes.length} записей ведут на один сервер.`);
    } else if (nodes.length / unique >= 3) {
        console.log(`\nВердикт: ${nodes.length} записей на ${unique} серверов, в среднем x${(nodes.length / unique).toFixed(1)} копий на сервер.`);
    } else {
        console.log(`\nВердикт: список выглядит как набор разных серверов.`);
    }
})();
