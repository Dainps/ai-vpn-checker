const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { once } = require('node:events');
const { expandInput } = require('../parser');

const sample = 'vless://fixture@demo.invalid:443#Example';
const unsupported = 'Приложение не поддерживается.';
const placeholder = 'vless://fixture@0.0.0.0:1#' + encodeURIComponent(unsupported);
const encode = text => Buffer.from(text).toString('base64');
const profile = JSON.stringify({ outbounds: [{ protocol: 'vless', settings: {
    vnext: [{ address: 'demo.invalid', port: 443, users: [{ id: 'fixture' }] }]
} }] });

async function fixture(t, routes) {
    const calls = [];
    const server = http.createServer((req, res) => {
        calls.push(req.url);
        const body = routes[req.url];
        if (!body) res.statusCode = 404;
        res.end(body);
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => { server.close(); server.closeAllConnections(); });
    return { url: 'http://127.0.0.1:' + server.address().port, calls };
}

test('An unsupported-app placeholder is a provider message, not a server', async t => {
    const { url, calls } = await fixture(t, { '/private': encode(placeholder) });
    const rows = await expandInput(url + '/private');
    assert.equal(rows.length, 0);
    assert.match(rows.warnings[0], /Подписка №1.*Приложение не поддерживается.*экспорт/i);
    assert.doesNotMatch(rows.warnings[0], /private|127\.0\.0\.1/);
    assert.deepEqual(calls, ['/private']);
});

test('Plain text, Base64 and JSON provider errors are reported without echoing private data', async t => {
    const { url } = await fixture(t, {
        '/one': unsupported, '/two': encode(unsupported),
        '/three': JSON.stringify({ message: unsupported, token: 'private' })
    });
    const rows = await expandInput(['/one','/two','/three'].map(path => url + path).join('\n'));
    assert.equal(rows.length, 0);
    assert.equal(rows.warnings.length, 3);
    for (const msg of rows.warnings) {
        assert.match(msg, /Приложение не поддерживается/);
        assert.doesNotMatch(msg, /private/);
    }
});

test('Other subscriptions still import, failures stay associated with their source', async t => {
    const { url } = await fixture(t, { '/one': placeholder, '/two': encode(sample), '/three': '<html>Portal</html>' });
    const rows = await expandInput(['/one','/two','/three','/four'].map(path => url + path).join('\n'));
    assert.equal(rows.length, 1);
    assert.equal(rows[0].name, 'Example');
    assert.match(rows.warnings.join('\n'), /№1.*Приложение не поддерживается/);
    assert.match(rows.warnings.join('\n'), /№3.*HTML/);
    assert.match(rows.warnings.join('\n'), /№4.*HTTP 404/);
});

test('Local Base64 exports support line breaks, URL-safe encoding and Xray JSON', async () => {
    for (const text of [sample, profile, encode(sample).match(/.{1,14}/g).join('\r\n'),
        Buffer.from(profile).toString('base64url'), encode(profile)]) {
        const rows = await expandInput(text);
        assert.equal(rows.length, 1);
        assert.equal(rows[0].host, 'demo.invalid');
    }
});

test('Remote Base64 JSON is decoded without following nested subscription URLs', async t => {
    const routes = { '/json': encode(profile) };
    const { url, calls } = await fixture(t, routes);
    routes['/nested'] = encode(url + '/unexpected');
    const rows = await expandInput(url + '/json\n' + url + '/nested');
    assert.equal(rows.length, 1);
    assert.equal(rows.warnings.length, 1);
    assert.deepEqual(calls, ['/json', '/nested']);
});
