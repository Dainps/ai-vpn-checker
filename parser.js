// Multi-protocol proxy link parser for Xray
// Supports: VLESS, Trojan, VMess, Shadowsocks
const http = require('http');
const https = require('https');

function fetchSubscription(url, options = {}, redirectCount = 0) {
    return new Promise((resolve, reject) => {
        if (redirectCount > 5) return reject(new Error('Too many redirects'));
        const client = url.startsWith('https:') ? https : http;
        const headers = {
            'User-Agent': options.userAgent || 'v2rayN/7.0',
            'Accept': '*/*'
        };
        if (options.hwid && options.hwid.trim()) {
            headers['x-hwid'] = options.hwid.trim();
        }
        const request = client.get(url, { headers, signal: options.signal, timeout: 15000 }, (res) => {
            if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
                res.resume();
                let nextUrl;
                try { nextUrl = new URL(res.headers.location, url).toString(); }
                catch { return reject(new Error('Некорректное перенаправление')); }
                return resolve(fetchSubscription(nextUrl, options, redirectCount + 1));
            }
            if (res.statusCode >= 400) {
                res.resume();
                return reject(new Error(`HTTP ${res.statusCode}`));
            }
            let data = '';
            res.setEncoding('utf8');
            res.on('error', reject);
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                const text = data.trim();
                if (text.startsWith('[') || text.startsWith('{')) {
                    return resolve(text);
                }
                try {
                    const decoded = Buffer.from(text, 'base64').toString('utf-8');
                    if (decoded.includes('://')) return resolve(decoded);
                } catch {}
                resolve(text);
            });
        }).on('error', reject);
        request.on('timeout', () => request.destroy(new Error('Таймаут подписки')));
    });
}

function formatHost(host) {
    return host.includes(':') ? '[' + host + ']' : host;
}

function splitEndpoint(value) {
    if (value.startsWith('[')) {
        const end = value.indexOf(']');
        return [value.slice(1, end), value.slice(end + 2)];
    }
    return value.split(':');
}

function xrayOutboundToNode(o, remarks = '') {
    const proto = o?.protocol;
    if (!['vless', 'vmess', 'trojan', 'shadowsocks'].includes(proto)) return null;
    const st = o.settings || {};
    const ss = o.streamSettings || { network: 'tcp', security: 'none' };
    const name = String(remarks || o.tag || '').trim();

    if (proto === 'vless') {
        const v = (st.vnext && st.vnext[0]) || {};
        const u = (v.users && v.users[0]) || {};
        if (!v.address || !u.id) return null;
        const qp = new URLSearchParams();
        qp.set('encryption', u.encryption || 'none');
        if (u.flow) qp.set('flow', u.flow);
        qp.set('security', ss.security || 'none');
        qp.set('type', ss.network || 'tcp');
        if (ss.security === 'reality' && ss.realitySettings) {
            const rs = ss.realitySettings;
            if (rs.serverName) qp.set('sni', rs.serverName);
            if (rs.fingerprint) qp.set('fp', rs.fingerprint);
            if (rs.publicKey) qp.set('pbk', rs.publicKey);
            if (rs.shortId) qp.set('sid', rs.shortId);
            if (rs.spiderX) qp.set('spx', rs.spiderX);
        } else if (ss.security === 'tls' && ss.tlsSettings) {
            const ts = ss.tlsSettings;
            if (ts.serverName) qp.set('sni', ts.serverName);
            if (ts.fingerprint) qp.set('fp', ts.fingerprint);
            if (Array.isArray(ts.alpn) && ts.alpn.length) qp.set('alpn', ts.alpn.join(','));
            if (ts.pinnedPeerCertSha256) qp.set('pcs', ts.pinnedPeerCertSha256);
            if (ts.allowInsecure) qp.set('allowInsecure', '1');
        }
        if (ss.finalmask) {
            try { qp.set('fm', JSON.stringify(ss.finalmask)); } catch {}
        }
        if (ss.network === 'grpc' && ss.grpcSettings && ss.grpcSettings.serviceName) {
            qp.set('serviceName', ss.grpcSettings.serviceName);
        } else if (ss.network === 'ws' && ss.wsSettings) {
            if (ss.wsSettings.path) qp.set('path', ss.wsSettings.path);
            if (ss.wsSettings.headers && ss.wsSettings.headers.Host) qp.set('host', ss.wsSettings.headers.Host);
        }
        const hostFmt = String(v.address).includes(':') ? `[${v.address}]` : v.address;
        const rawLink = `vless://${u.id}@${hostFmt}:${v.port}?${qp.toString()}#${encodeURIComponent(name || `${v.address}:${v.port}`)}`;
        return {
            protocol: 'vless',
            rawLink,
            name: name || `${v.address}:${v.port}`,
            host: String(v.address),
            port: parseInt(v.port, 10),
            uuid: u.id,
            encryption: u.encryption || 'none',
            flow: u.flow || '',
            streamSettings: ss
        };
    }

    if (proto === 'vmess') {
        const v = st.vnext?.[0];
        const user = v?.users?.[0];
        if (!v?.address || !user?.id) return null;
        const data = {
            v: '2', ps: name, add: v.address, port: v.port, id: user.id, aid: user.alterId || 0,
            net: ss.network, tls: ss.security, sni: ss.tlsSettings?.serverName,
            host: ss.wsSettings?.headers?.Host, path: ss.wsSettings?.path || ss.grpcSettings?.serviceName
        };
        const rawLink = 'vmess://' + Buffer.from(JSON.stringify(data)).toString('base64');
        return { ...parseVmess(rawLink), streamSettings: ss };
    }

    if (proto === 'shadowsocks') {
        const server = st.servers?.[0];
        if (!server?.address || !server.password || !server.method) return null;
        const { address: host, password, method, port } = server;
        const user = Buffer.from(method + ':' + password).toString('base64url');
        const label = name || host + ':' + port;
        const rawLink = 'ss://' + user + '@' + formatHost(host) + ':' + port + '#' + encodeURIComponent(label);
        return { protocol: proto, host, port: Number(port), name: label, password, method, rawLink, streamSettings: ss };
    }

    if (proto === 'trojan') {
        const s = (st.servers && st.servers[0]) || {};
        if (!s.address || !s.password) return null;
        const params = new URLSearchParams({ type: ss.network || 'tcp', security: ss.security || 'tls' });
        if (ss.tlsSettings?.serverName) params.set('sni', ss.tlsSettings.serverName);
        if (ss.wsSettings?.path) params.set('path', ss.wsSettings.path);
        if (ss.wsSettings?.headers?.Host) params.set('host', ss.wsSettings.headers.Host);
        if (ss.grpcSettings?.serviceName) params.set('serviceName', ss.grpcSettings.serviceName);
        const rawLink = `trojan://${encodeURIComponent(s.password)}@${formatHost(s.address)}:${s.port}?${params}#${encodeURIComponent(name || `${s.address}:${s.port}`)}`;
        return {
            protocol: 'trojan',
            rawLink,
            name: name || `${s.address}:${s.port}`,
            host: String(s.address),
            port: parseInt(s.port, 10),
            password: s.password,
            streamSettings: ss
        };
    }

    return null;
}

function parseXrayJsonConfigs(jsonText) {
    try {
        const parsed = JSON.parse(jsonText);
        const arr = Array.isArray(parsed) ? parsed : [parsed];
        const nodes = [];
        for (const cfg of arr) {
            if (!cfg || !Array.isArray(cfg.outbounds)) continue;
            const remarks = cfg.remarks || '';
            for (const o of cfg.outbounds) {
                let n;
                try { n = xrayOutboundToNode(o, remarks); } catch { continue; }
                if (n && n.host !== '0.0.0.0' && n.host !== '127.0.0.1' && n.uuid !== '00000000-0000-0000-0000-000000000000') {
                    nodes.push(n);
                }
            }
        }
        return nodes;
    } catch {
        return [];
    }
}

function parseLink(rawLink) {
    const link = rawLink.trim();
    if (!link || link.startsWith('//') || link.startsWith('#')) return null;

    let node = null;
    if (link.startsWith('vless://')) {
        node = parseVless(link);
    } else if (link.startsWith('trojan://')) {
        node = parseTrojan(link);
    } else if (link.startsWith('vmess://')) {
        node = parseVmess(link);
    } else if (link.startsWith('ss://')) {
        node = parseShadowsocks(link);
    }

    if (!node) return null;

    // Filter out dummy/info nodes that VPN providers put in subscriptions
    if (node.host === '0.0.0.0' || node.host === '127.0.0.1' || node.host === '192.0.2.1') return null;
    if (node.uuid === '00000000-0000-0000-0000-000000000000') return null;

    return node;
}

function parseVless(raw) {
    const hashIdx = raw.indexOf('#');
    let name = 'VLESS Node';
    let mainPart = raw.slice(8);
    if (hashIdx !== -1) {
        name = decodeURIComponent(raw.slice(hashIdx + 1));
        mainPart = raw.slice(8, hashIdx);
    }

    const atIdx = mainPart.indexOf('@');
    if (atIdx === -1) return null;
    const uuid = mainPart.slice(0, atIdx);

    const afterAt = mainPart.slice(atIdx + 1);
    const qIdx = afterAt.indexOf('?');
    let hostPort = afterAt;
    let queryStr = '';
    if (qIdx !== -1) {
        hostPort = afterAt.slice(0, qIdx);
        queryStr = afterAt.slice(qIdx + 1);
    }

    let host, port;
    if (hostPort.startsWith('[')) {
        const closeB = hostPort.indexOf(']');
        host = hostPort.slice(1, closeB);
        port = hostPort.slice(closeB + 2);
    } else {
        const parts = splitEndpoint(hostPort);
        host = parts[0];
        port = parts[1] || '443';
    }

    const params = Object.fromEntries(new URLSearchParams(queryStr));

    const streamSettings = {
        network: params.type || 'tcp',
        security: params.security || 'none',
    };

    if (streamSettings.security === 'reality') {
        streamSettings.realitySettings = {
            show: false,
            fingerprint: params.fp || 'chrome',
            serverName: params.sni || host,
            publicKey: params.pbk || '',
            shortId: params.sid || '',
            spiderX: params.spx || '/'
        };
    } else if (streamSettings.security === 'tls') {
        streamSettings.tlsSettings = {
            serverName: params.sni || host,
            allowInsecure: params.allowInsecure === '1' || params.allowInsecure === 'true' || params.insecure === '1',
            fingerprint: params.fp || 'chrome',
            alpn: params.alpn ? params.alpn.split(',') : undefined
        };
        if (params.pcs) {
            streamSettings.tlsSettings.pinnedPeerCertSha256 = params.pcs;
        }
    }

    if (params.fm) {
        try {
            streamSettings.finalmask = JSON.parse(params.fm);
        } catch {}
    }

    if (streamSettings.network === 'ws') {
        streamSettings.wsSettings = {
            path: params.path || '/',
            headers: {
                Host: params.host || params.sni || host
            }
        };
    } else if (streamSettings.network === 'grpc') {
        streamSettings.grpcSettings = {
            serviceName: params.serviceName || params.path || ''
        };
    }

    return {
        protocol: 'vless',
        rawLink: raw,
        name: name.trim() || `${host}:${port}`,
        host,
        port: parseInt(port, 10),
        uuid,
        encryption: params.encryption || 'none',
        flow: params.flow || '',
        streamSettings
    };
}

function parseTrojan(raw) {
    const hashIdx = raw.indexOf('#');
    let name = 'Trojan Node';
    let mainPart = raw.slice(9);
    if (hashIdx !== -1) {
        name = decodeURIComponent(raw.slice(hashIdx + 1));
        mainPart = raw.slice(9, hashIdx);
    }

    const atIdx = mainPart.indexOf('@');
    if (atIdx === -1) return null;
    const password = decodeURIComponent(mainPart.slice(0, atIdx));

    const afterAt = mainPart.slice(atIdx + 1);
    const qIdx = afterAt.indexOf('?');
    let hostPort = afterAt;
    let queryStr = '';
    if (qIdx !== -1) {
        hostPort = afterAt.slice(0, qIdx);
        queryStr = afterAt.slice(qIdx + 1);
    }

    const parts = splitEndpoint(hostPort);
    const host = parts[0];
    const port = parseInt(parts[1] || '443', 10);
    const params = Object.fromEntries(new URLSearchParams(queryStr));

    const streamSettings = {
        network: params.type || 'tcp',
        security: params.security || 'tls',
        tlsSettings: {
            serverName: params.sni || host,
            allowInsecure: false
        }
    };

    if (streamSettings.network === 'ws') {
        streamSettings.wsSettings = {
            path: params.path || '/',
            headers: { Host: params.host || params.sni || host }
        };
    } else if (streamSettings.network === 'grpc') {
        streamSettings.grpcSettings = {
            serviceName: params.serviceName || params.path || ''
        };
    }

    return {
        protocol: 'trojan',
        rawLink: raw,
        name: name.trim() || `${host}:${port}`,
        host,
        port,
        password,
        streamSettings
    };
}

function parseVmess(raw) {
    try {
        const b64 = raw.slice(8);
        const jsonStr = Buffer.from(b64, 'base64').toString('utf-8');
        const v = JSON.parse(jsonStr);

        const streamSettings = {
            network: v.net || 'tcp',
            security: v.tls || 'none',
        };

        if (streamSettings.security === 'tls') {
            streamSettings.tlsSettings = {
                serverName: v.sni || v.host || v.add,
                allowInsecure: false
            };
        }

        if (streamSettings.network === 'grpc') {
            streamSettings.grpcSettings = { serviceName: v.path || '' };
        }
        if (streamSettings.network === 'ws') {
            streamSettings.wsSettings = {
                path: v.path || '/',
                headers: { Host: v.host || v.sni || v.add }
            };
        }

        return {
            protocol: 'vmess',
            rawLink: raw,
            name: (v.ps || `${v.add}:${v.port}`).trim(),
            host: v.add,
            port: parseInt(v.port, 10),
            uuid: v.id,
            alterId: parseInt(v.aid || '0', 10),
            streamSettings
        };
    } catch {
        return null;
    }
}

function splitCredentials(value) {
    const index = value.indexOf(':');
    return [value.slice(0, index), value.slice(index + 1)];
}

function parseShadowsocks(raw) {
    try {
        const hashIdx = raw.indexOf('#');
        let name = 'Shadowsocks Node';
        let mainPart = raw.slice(5);
        if (hashIdx !== -1) {
            name = decodeURIComponent(raw.slice(hashIdx + 1));
            mainPart = raw.slice(5, hashIdx);
        }

        let method, password, host, port;
        if (mainPart.includes('@')) {
            const [userinfo, hostport] = mainPart.split('@');
            const decodedUser = Buffer.from(userinfo, 'base64').toString('utf-8');
            if (decodedUser.includes(':')) {
                [method, password] = splitCredentials(decodedUser);
            } else {
                [method, password] = splitCredentials(userinfo);
            }
            [host, port] = splitEndpoint(hostport);
        } else {
            const decoded = Buffer.from(mainPart, 'base64').toString('utf-8');
            const at = decoded.indexOf('@');
            [method, password] = splitCredentials(decoded.slice(0, at));
            [host, port] = splitEndpoint(decoded.slice(at + 1));
        }

        return {
            protocol: 'shadowsocks',
            rawLink: raw,
            name: name.trim() || `${host}:${port}`,
            host,
            port: parseInt(port, 10),
            method,
            password,
            streamSettings: { network: 'tcp' }
        };
    } catch {
        return null;
    }
}

async function expandInput(inputData, options = {}) {
    const trimmedAll = (inputData || '').trim();
    const warnings = [];
    const directNodes = [];
    const allLinks = [];

    if (trimmedAll.startsWith('[') || trimmedAll.startsWith('{')) {
        directNodes.push(...parseXrayJsonConfigs(trimmedAll));
    } else {
        const rawLines = trimmedAll.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
        for (const line of rawLines) {
            options.signal?.throwIfAborted();
            if (line.startsWith('http://') || line.startsWith('https://')) {
                try {
                    const subText = await fetchSubscription(line, options);
                    if (subText.startsWith('[') || subText.startsWith('{')) {
                        const jNodes = parseXrayJsonConfigs(subText);
                        directNodes.push(...jNodes);
                    } else {
                        const subLines = subText.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
                        for (const sl of subLines) {
                            if (sl.includes('0.0.0.0') || sl.includes('00000000-0000-0000-0000-000000000000')) {
                                const hashIdx = sl.indexOf('#');
                                if (hashIdx !== -1) {
                                    try { warnings.push(decodeURIComponent(sl.slice(hashIdx + 1)).trim()); } catch {}
                                }
                            }
                        }
                        allLinks.push(...subLines);
                    }
                } catch (err) {
                    options.signal?.throwIfAborted();
                    warnings.push('Ошибка загрузки подписки — ' + (err.code || (/^(HTTP \d+|Таймаут подписки)$/.test(err.message) ? err.message : 'нет ответа')));
                }
            } else {
                allLinks.push(line);
            }
        }
    }

    const seen = new Set();
    const nodes = [];
    const candidates = [...directNodes];
    for (const link of allLinks) {
        try {
            const node = parseLink(link);
            if (node) candidates.push(node);
        } catch { warnings.push('Пропущена некорректная ссылка'); }
    }

    for (const node of candidates) {
        if (typeof node.host !== 'string' || !node.host || !(node.uuid || node.password) || !Number.isInteger(node.port) || node.port < 1 || node.port > 65535) {
            warnings.push('Пропущена конфигурация без адреса, порта или данных подключения');
            continue;
        }
        const key = JSON.stringify(buildXrayConfig(node, 0).outbounds);
        if (!seen.has(key)) {
            seen.add(key);
            nodes.push(node);
        }
    }
    nodes.warnings = [...new Set(warnings)];
    return nodes;
}

function buildXrayConfig(node, httpInboundPort, options = {}) {
    let outbound = {};
    const streamSettings = JSON.parse(JSON.stringify(node.streamSettings || { network: 'tcp' }));

    if (node.protocol === 'vless') {
        outbound = {
            protocol: 'vless',
            settings: {
                vnext: [{
                    address: node.host,
                    port: node.port,
                    users: [{
                        id: node.uuid,
                        encryption: node.encryption || 'none',
                        flow: node.flow || ''
                    }]
                }]
            },
            streamSettings
        };
    } else if (node.protocol === 'trojan') {
        outbound = {
            protocol: 'trojan',
            settings: {
                servers: [{
                    address: node.host,
                    port: node.port,
                    password: node.password
                }]
            },
            streamSettings
        };
    } else if (node.protocol === 'vmess') {
        outbound = {
            protocol: 'vmess',
            settings: {
                vnext: [{
                    address: node.host,
                    port: node.port,
                    users: [{
                        id: node.uuid,
                        alterId: node.alterId || 0,
                        security: 'auto'
                    }]
                }]
            },
            streamSettings
        };
    } else if (node.protocol === 'shadowsocks') {
        outbound = {
            protocol: 'shadowsocks',
            settings: {
                servers: [{
                    address: node.host,
                    port: node.port,
                    method: node.method,
                    password: node.password
                }]
            },
            streamSettings
        };
    }

    if (options.directInterface && options.directInterface.name && options.directInterface.ip) {
        outbound.sendThrough = options.directInterface.ip;
        outbound.streamSettings = outbound.streamSettings || {};
        outbound.streamSettings.sockopt = {
            ...(outbound.streamSettings.sockopt || {}),
            interface: options.directInterface.name
        };
    }

    return {
        log: { loglevel: 'none' },
        inbounds: [
            {
                port: httpInboundPort,
                listen: '127.0.0.1',
                protocol: 'http',
                settings: { timeout: 15 }
            }
        ],
        outbounds: [outbound]
    };
}

module.exports = { parseLink, expandInput, fetchSubscription, buildXrayConfig };
