const fs = require('node:fs');
const path = require('node:path');
const { testSingleNode } = require('./xrayRunner');
const { config } = require('./config');

class Scan {
    constructor() {
        this.controller = new AbortController();
        this.signal = this.controller.signal;
    }

    pause() {
        if (!this.gate) this.gate = new Promise(resolve => { this.release = resolve; });
    }

    resume() {
        this.release?.();
        this.gate = null;
    }

    stop() {
        this.controller.abort();
        this.resume();
    }

    async run(nodes, options, report, test = testSingleNode, concurrency = config.concurrency) {
        const results = [];
        let next = 0;
        const worker = async id => {
            while (next < nodes.length) {
                while (this.gate) await this.gate;
                if (this.signal.aborted || next >= nodes.length) return;
                const node = nodes[next++];
                const result = await test(node, 25100 + id * 5, { ...options, signal: this.signal });
                if (this.signal.aborted) return;
                if (node.occurrences) {
                    result.occurrences = node.occurrences;
                    if (node.aliases) result.aliases = node.aliases;
                }
                results.push(result);
                report(result, results.length, nodes.length);
            }
        };
        await Promise.all(Array.from({ length: Math.min(concurrency, nodes.length) }, (_, i) => worker(i)));
        return results.sort((a, b) => Number(b.alive) - Number(a.alive)
            || (b.score || 0) - (a.score || 0) || (a.latencyMs ?? Infinity) - (b.latencyMs ?? Infinity));
    }
}

function saveResults(results, directory = __dirname) {
    const links = results.filter(r => r.alive && r.ai?.antigravity?.ok && r.rawLink).map(r => r.rawLink);
    fs.writeFileSync(path.join(directory, 'working_for_antigravity.txt'), links.join('\n'), { mode: 0o600 });
    fs.writeFileSync(path.join(directory, 'results.json'), JSON.stringify(results, null, 2), { mode: 0o600 });
}

module.exports = { Scan, saveResults };
