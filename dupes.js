#!/usr/bin/env node
// node dupes.js [links.txt] or node dupes.js --results [results.json]
const fs = require('node:fs');
const path = require('node:path');
const { expandInput } = require('./parser');
const { duplicateReport, endpointKey } = require('./public/duplicates');

function names(row) {
    return [row.name, ...(row.aliases || [])].join(' / ');
}

function printGroups(title, groups) {
    console.log('\n' + title + ' — ' + groups.size);
    for (const [key, rows] of groups) {
        console.log('  ' + key);
        for (const row of rows) console.log('    ' + names(row));
    }
}

async function main() {
    const saved = process.argv[2] === '--results';
    const file = process.argv[saved ? 3 : 2] || path.join(__dirname, saved ? 'results.json' : 'links.txt');
    const text = fs.readFileSync(file, 'utf8');
    // Saved reports are always read offline. Do not fetch any URLs in their fields.
    const rows = saved ? JSON.parse(text) : await expandInput(text);
    if (!Array.isArray(rows)) throw new Error('Ожидался файл results.json');
    for (const warning of rows.warnings || []) console.warn(warning);
    const report = duplicateReport(rows);
    console.log('Конфигураций — ' + rows.length);
    if (saved && rows.some(r => !r.occurrences)) {
        console.log('В старом отчёте нет данных о копиях. Загрузите исходную подписку повторно.');
    } else {
        console.log('Повторных записей — ' + report.copies);
        for (const row of report.exact) console.log('  ×' + row.occurrences + ' ' + names(row));
    }
    printGroups('Общий адрес и порт', report.endpoint);
    if (saved) {
        printGroups('Общий выходной IP', report.exit);
    } else {
        const identities = new Map();
        for (const row of rows) {
            const key = JSON.stringify([endpointKey(row), row.protocol, row.uuid || row.password]);
            if (!identities.has(key)) identities.set(key, []);
            identities.get(key).push(row);
        }
        console.log('\nОдинаковые данные подключения при разных настройках');
        for (const group of identities.values()) {
            if (group.length > 1) console.log('  ' + endpointKey(group[0]) + ' — ' + group.map(names).join(' · '));
        }
    }
    if (report.endpoint.size || report.exit.size)
        console.log('Совпадение адреса или IP само по себе не доказывает, что сервер один.');
}

main().catch(err => {
    console.error(err instanceof SyntaxError ? 'Ошибка чтения JSON' : err.message);
    process.exitCode = 1;
});
