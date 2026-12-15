'use strict';

// This report only compares fields already present in the current results.
function endpointKey(row) {
    const host = String(row.host || '').toLowerCase().replace(/\.$/, '');
    if (!host || !row.port) return '';
    return (host.includes(':') ? '[' + host + ']' : host) + ':' + row.port;
}

function exitKey(row) {
    if (!row.alive || row.geoError || typeof row.ip !== 'string') return '';
    const ip = row.ip.trim();
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        return ip !== '0.0.0.0' && ip.split('.').every(n => Number(n) <= 255) ? ip : '';
    }
    if (!ip.includes(':') || !/^[a-f\d:.]+$/i.test(ip)) return '';
    try {
        const normalized = new URL('http://[' + ip + ']/').hostname.slice(1, -1);
        return normalized === '::' ? '' : normalized;
    } catch { return ''; }
}

function duplicateReport(rows) {
    const endpoint = new Map();
    const exit = new Map();
    const exact = [];
    let copies = 0;
    function add(map, key, row) {
        if (!key) return;
        if (!map.has(key)) map.set(key, []);
        map.get(key).push(row);
    }
    for (const row of rows) {
        if (row.occurrences > 1) {
            exact.push(row);
            copies += row.occurrences - 1;
        }
        add(endpoint, endpointKey(row), row);
        add(exit, exitKey(row), row);
    }
    for (const map of [endpoint, exit]) {
        for (const [key, members] of map) if (members.length < 2) map.delete(key);
    }
    return { exact, copies, endpoint, exit };
}

if (typeof module !== 'undefined') module.exports = { duplicateReport, endpointKey, exitKey };
