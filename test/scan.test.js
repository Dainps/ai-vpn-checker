const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { once } = require('node:events');
const { Scan, saveResults } = require('../scan');
const { createServer } = require('../webServer');

test('Progress reports completions only, including 4 of 4', async () => {
    const progress = [];
    const scan = new Scan();
    const results = await scan.run([1, 2, 3, 4], {}, (_, count) => progress.push(count),
        async score => ({ alive: true, score }), 4);
    assert.deepEqual(progress, [1, 2, 3, 4]);
    assert.deepEqual(results.map(r => r.score), [4, 3, 2, 1]);
});

test('Pause blocks new work until resume', async () => {
    const scan = new Scan();
    const seen = [];
    const run = scan.run([1, 2], {}, item => {
        seen.push(item);
        if (item === 1) scan.pause();
    }, async n => n, 1);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(seen, [1]);
    scan.resume();
    await run;
    assert.deepEqual(seen, [1, 2]);
});

test('Stop releases paused workers', async () => {
    const scan = new Scan();
    scan.pause();
    const run = scan.run([1, 2], {}, assert.fail, assert.fail, 2);
    scan.stop();
    assert.deepEqual(await run, []);
});

test('A complete scan with zero matches clears previous links', t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'checker-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const saved = () => fs.readFileSync(path.join(dir, 'working_for_antigravity.txt'), 'utf8');
    saveResults([{ alive: true, ai: { antigravity: { ok: true } }, rawLink: 'old' }], dir);
    assert.equal(saved(), 'old');
    saveResults([{ alive: false }], dir);
    assert.equal(saved(), '');
});

async function localServer(t, options) {
    const server = createServer({ check: () => [], ...options });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => { server.close(); server.closeAllConnections(); });
    return (route, data = {}) => fetch('http://127.0.0.1:' + server.address().port + '/api/' + route, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data)
    });
}

test('Web streams progress and persists only complete results', async t => {
    let saved;
    const post = await localServer(t, {
        expand: async () => [1, 2, 3, 4], test: async n => ({ score: n }), save: rows => { saved = rows; }
    });
    const text = await (await post('scan')).text();
    const events = text.trim().split('\n').map(line => JSON.parse(line));
    assert.equal(events.at(-1).type, 'done');
    assert.deepEqual(events.filter(e => e.type === 'result').map(e => e.done), [1, 2, 3, 4]);
    assert.equal(saved.length, 4);
});

test('Concurrent scan is refused, cancellation interrupts loading without saving', { timeout: 5000 }, async t => {
    let saved = false;
    const post = await localServer(t, {
        expand: async (_, { signal }) => { await once(signal, 'abort'); return []; },
        save: () => { saved = true; }
    });
    const reader = (await post('scan')).body.getReader();
    const first = JSON.parse(new TextDecoder().decode((await reader.read()).value));
    assert.equal((await post('scan')).status, 409);
    assert.equal((await post('control', { id: first.id, action: 'stop' })).status, 200);
    const last = JSON.parse(new TextDecoder().decode((await reader.read()).value));
    assert.equal(last.type, 'stopped');
    assert.equal(saved, false);
});
