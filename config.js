const fs = require('node:fs');
const path = require('node:path');
const configFile = path.join(__dirname, 'config.json');
const defaults = { xrayPath: 'C:\\Program Files\\FlyFrogLLC\\Happ\\core\\xray.exe', concurrency: 4 };

function readConfig() {
    const saved = fs.existsSync(configFile) ? JSON.parse(fs.readFileSync(configFile, 'utf8')) : {};
    const xrayPath = process.env.XRAY_PATH || saved.xrayPath || defaults.xrayPath;
    const concurrency = saved.concurrency ?? defaults.concurrency;
    if (typeof xrayPath !== 'string' || !Number.isInteger(concurrency) || concurrency < 1 || concurrency > 4)
        throw new Error('Проверьте config.json — укажите путь xrayPath и целое число concurrency от 1 до 4.');
    return { xrayPath: path.resolve(__dirname, xrayPath), concurrency };
}

function diagnostics(config) {
    const issues = [];
    if (process.platform !== 'win32') issues.push('Для проверки нужна Windows 10 или 11.');
    let installed = false;
    try { installed = fs.statSync(config.xrayPath).isFile(); } catch {}
    if (!installed)
        issues.push('Не найден xray.exe. Укажите путь в config.json или XRAY_PATH и перезапустите приложение.');
    if (process.platform === 'win32' && !(process.env.PATH || '').split(';').some(dir => fs.existsSync(path.join(dir, 'curl.exe'))))
        issues.push('Не найден curl.exe в PATH.');
    return issues;
}

module.exports = { config: readConfig(), diagnostics };
