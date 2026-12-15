const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { buildXrayConfig } = require('./parser');
const { testNode } = require('./checker');

const { config } = require('./config');
const { setTimeout: delay } = require('node:timers/promises');
const XRAY_PATH = config.xrayPath;

const VIRTUAL_IFACE_RE = /happ|xray|sing|tun|tap|wintun|wireguard|tailscale|zerotier|openvpn|amnezia|nekobox|clash|v2ray|warp|cloudflare|vethernet|wsl|docker|vmware|virtualbox|hyper-v|bluetooth|loopback|pseudo|isatap|teredo/i;
const PREFERRED_IFACE_RE = /ethernet|wi-?fi|wlan|беспровод|локальн|lan/i;

let cachedPhys = { ts: 0, value: null };

function detectPhysicalInterface(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && now - cachedPhys.ts < 10000) {
        return cachedPhys.value;
    }
    const ifaces = os.networkInterfaces();
    const candidates = [];
    for (const [name, addrs] of Object.entries(ifaces)) {
        if (VIRTUAL_IFACE_RE.test(name)) continue;
        for (const a of addrs || []) {
            if (a.family !== 'IPv4' || a.internal) continue;
            const ip = a.address;
            // Skip APIPA, CGNAT/Tailscale, Happ/Sing-box TUN ranges, benchmark/fake-ip
            if (ip.startsWith('169.254.') || ip.startsWith('100.64.') || ip.startsWith('100.') || ip.startsWith('172.19.') || ip.startsWith('198.18.')) continue;
            candidates.push({
                name,
                ip,
                preferred: PREFERRED_IFACE_RE.test(name) ? 1 : 0
            });
        }
    }
    candidates.sort((a, b) => b.preferred - a.preferred);
    const picked = candidates[0] ? { name: candidates[0].name, ip: candidates[0].ip } : null;
    cachedPhys = { ts: now, value: picked };
    return picked;
}

async function testSingleNode(node, port = 25001, options = {}) {
    const bypassVpn = options.bypassVpn !== false;
    const directInterface = bypassVpn ? (options.directInterface || detectPhysicalInterface()) : null;
    const configPath = path.join(__dirname, `tmp_cfg_${port}_${Date.now()}.json`);
    const { name, protocol, host, rawLink } = node;
    const base = { name, protocol, host, port: node.port, rawLink };
    // Keep child process listeners local to this one result.
    const controller = new AbortController();
    const { signal } = controller;
    const abort = () => controller.abort();
    options.signal?.addEventListener('abort', abort, { once: true });
    let child;
    try {
        options.signal?.throwIfAborted();
        const xrayConfig = buildXrayConfig(node, port, { directInterface });
        fs.writeFileSync(configPath, JSON.stringify(xrayConfig), { mode: 0o600 });
        child = spawn(XRAY_PATH, ['run', '-c', configPath], {
            windowsHide: true, stdio: 'ignore', signal
        });
        const exited = new Promise((_, reject) => {
            child.on('error', err => reject(new Error('Ошибка запуска Xray (' + err.code + ')')));
            child.once('exit', code => reject(new Error('Xray завершился (код ' + code + ')')));
        });
        await Promise.race([delay(800, undefined, { signal }), exited]);
        const result = await Promise.race([testNode(port, signal), exited]);
        return { ...base, ...result };
    } catch (err) {
        return { ...base, alive: false, score: 0, error: err.message };
    } finally {
        options.signal?.removeEventListener('abort', abort);
        if (child?.pid && child.exitCode === null && child.signalCode === null) {
            const closed = new Promise(resolve => child.once('close', resolve));
            abort();
            await Promise.race([closed, delay(1000, undefined, { ref: false })]);
        }
        abort();
        try { fs.unlinkSync(configPath); } catch {}
    }
}

module.exports = { testSingleNode, detectPhysicalInterface, XRAY_PATH };
