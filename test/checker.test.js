const test = require('node:test');
const assert = require('node:assert/strict');
const { summarize } = require('../checker');
const { expandInput, parseLink } = require('../parser');

const answer = (code, seconds, url = '') => ({ stdout: [code, seconds, url].join('|') });
const timeout = { error: 'Таймаут' };
const geo = { stdout: '{"status":"success","country":"Test"}' };

test('Geolocation errors do not override service results or HTTP timing', () => {
    const row = summarize({ stdout: 'invalid' }, [
        answer(400, 0.1), answer(302, 0.2), answer(429, 0.3), answer(503, 0.4)
    ]);
    assert.ok(row.alive);
    assert.ok(row.geoError);
    assert.equal(row.latencyMs, 250);
    assert.equal(row.ai.openai.status, 'HTTP 429');
    assert.equal(row.ai.claude.status, 'HTTP 503');
    assert.equal(row.score, 2);
});

test('Timeout and HTTP 403 have distinct diagnostics', () => {
    const row = summarize(geo, [timeout, timeout, timeout, answer(403, 0.25)]);
    assert.equal(row.ai.openai.status, 'Таймаут');
    assert.equal(row.ai.claude.status, 'HTTP 403');
    assert.equal(row.latencyMs, 250);
    assert.equal(row.score, 0);
});

test('No timing is fabricated when all four checks time out', () => {
    const row = summarize(timeout, Array(4).fill(timeout));
    assert.equal(row.alive, false);
    assert.equal(row.latencyMs, null);
    assert.equal(row.score, 0);
});

test('Both Google responses appear in the report', () => {
    const row = summarize(geo, [answer(400, 1), answer(503, 1), timeout, timeout]);
    assert.match(row.ai.antigravity.status, /400.*503/);
    assert.equal(row.ai.antigravity.ok, false);
});

test('Supported JSON profiles can be copied and parsed again', async () => {
    const vnext = [{ address: 'demo.invalid', port: 443, users: [{ id: 'test' }] }];
    const servers = [{ address: 'demo.invalid', port: 443, password: 'a:b@c', method: 'test' }];
    const nodes = await expandInput(JSON.stringify({ outbounds:
        ['vless', 'trojan', 'vmess', 'shadowsocks'].map(protocol => ({ protocol, settings: { vnext, servers } }))
    }));
    assert.equal(nodes.length, 4);
    for (const n of nodes) {
        const roundtrip = parseLink(n.rawLink);
        for (const key of ['protocol', 'host', 'port', 'uuid', 'password'])
            assert.equal(roundtrip[key], n[key]);
    }
});

test('Invalid names do not discard valid input, only duplicate profiles are merged', async () => {
    const link = 'vless://test@demo.invalid:443';
    const nodes = await expandInput([link, link + '#same', link + '#%', link + '?type=ws'].join('\n'));
    assert.equal(nodes.length, 2);
    assert.ok(nodes.warnings.length);
});
