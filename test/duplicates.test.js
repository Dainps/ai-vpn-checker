const test = require('node:test');
const assert = require('node:assert/strict');
const { expandInput } = require('../parser');
const { Scan } = require('../scan');
const { duplicateReport } = require('../public/duplicates');

test('Labels and query parameter order do not trigger extra jobs, aliases survive the report', async () => {
    const prefix = 'vless://fixture@demo.invalid:443?';
    const nodes = await expandInput([
        prefix + 'type=ws&path=/a#Germany',
        prefix + 'path=/a&type=ws#Japan',
        prefix + 'path=/a&type=ws#Japan',
        prefix + 'path=/a&type=ws#France'
    ].join('\n'));
    let calls = 0;
    const rows = await new Scan().run(nodes, {}, () => {}, async n => {
        calls++;
        return { name: n.name, host: n.host, port: n.port };
    });
    assert.equal(calls, 1);
    const report = duplicateReport(JSON.parse(JSON.stringify(rows)));
    assert.equal(report.copies, 3);
    assert.deepEqual(report.exact[0].aliases, ['Japan', 'France']);
    assert.equal(report.exact[0].name, 'Germany');
    assert.equal(report.endpoint.size, 0);
});

test('Settings, credentials and ports remain distinct even at one address', async () => {
    const nodes = await expandInput([
        'vless://a@demo.invalid:443?type=ws&path=/x#A',
        'vless://a@demo.invalid:443?type=ws&path=/y#B',
        'vless://b@DEMO.invalid:443?type=ws&path=/x#C',
        'vless://a@demo.invalid:444?type=ws&path=/x#D'
    ].join('\n'));
    const report = duplicateReport(nodes);
    assert.equal(nodes.length, 4);
    assert.equal(report.copies, 0);
    assert.deepEqual(report.endpoint.get('demo.invalid:443').map(r => r.name), ['A', 'B', 'C']);
});

test('Only actual exit IPs form groups, independent of server name, country or host', () => {
    const rows = [
        { host: 'a.invalid', country: 'A', ip: '192.0.2.10' },
        { host: 'b.invalid', country: 'B', ip: '192.0.2.10' },
        { host: 'c.invalid', ip: '2001:DB8::1' }, { host: 'd.invalid', ip: '2001:db8:0:0::1' },
        { ip: '192.0.2.10', geoError: 'error' }, { ip: '192.0.2.10', alive: false },
        { ip: 'Unknown' }, { ip: 'Unknown' }, { ip: '' }, {}, {}, { ip: '0.0.0.0' }, { ip: '0.0.0.0' }
    ].map(row => ({ alive: true, port: 443, ...row }));
    const report = duplicateReport(rows);
    assert.equal(report.endpoint.size, 0);
    assert.equal(report.exit.size, 2);
    assert.deepEqual(report.exit.get('192.0.2.10'), rows.slice(0, 2));
    assert.deepEqual(report.exit.get('2001:db8::1'), rows.slice(2, 4));
    assert.equal(report.copies, 0);
});

test('Xray JSON key order does not change the effective profile', async () => {
    const settings = { vnext: [{ address: 'demo.invalid', port: 443, users: [{ id: 'test' }] }] };
    const profiles = [{ network: 'tcp', security: 'none' }, { security: 'none', network: 'tcp' }]
        .map((streamSettings, i) => ({ remarks: 'Test ' + i, outbounds: [{ protocol: 'vless', settings, streamSettings }] }));
    const rows = await expandInput(JSON.stringify(profiles));
    assert.equal(rows.length, 1);
    assert.deepEqual(rows[0].aliases, ['Test 1']);
});
