'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const SHIM = path.join(__dirname, '..', 'docker', 'systemctl-shim.py');

// Fake turnserver: argv[0] ends in "turnserver" and carries one tenant's conf.
function fakeTurn(slug) {
    const child = spawn('bash', ['-c',
        `exec -a /usr/bin/turnserver python3 -c 'import time; time.sleep(60)' ` +
        `-c /etc/sokrat/turn/${slug}/turnserver.conf`], { stdio: 'ignore' });
    return child;
}

function tenantPid(runDir, slug) {
    return execFileSync('python3', ['-c',
        'import importlib.util,sys\n' +
        'from pathlib import Path\n' +
        `s=importlib.util.spec_from_file_location("shim", ${JSON.stringify(SHIM)})\n` +
        'm=importlib.util.module_from_spec(s); s.loader.exec_module(m)\n' +
        `print(m.get_tenant_pid(${JSON.stringify(slug)}))`], {
        encoding: 'utf8', env: { ...process.env, SOKRAT_TURN_RUN_DIR: runDir }
    }).trim();
}

test('a pid reused by another tenant turnserver does not count as running', async (t) => {
    const runDir = fs.mkdtempSync(path.join(os.tmpdir(), 'turn-run-'));
    const demo = fakeTurn('pbx-demo');
    t.after(() => demo.kill());
    await new Promise((resolve) => setTimeout(resolve, 300));

    // Stale sales pid file pointing at the demo relay (container restart reuse).
    fs.writeFileSync(path.join(runDir, 'pbx-sales.pid'), String(demo.pid));
    assert.equal(tenantPid(runDir, 'pbx-sales'), 'None');

    fs.writeFileSync(path.join(runDir, 'pbx-demo.pid'), String(demo.pid));
    assert.equal(tenantPid(runDir, 'pbx-demo'), String(demo.pid));
});

test('a dead pid does not count as running', () => {
    const runDir = fs.mkdtempSync(path.join(os.tmpdir(), 'turn-run-'));
    fs.writeFileSync(path.join(runDir, 'pbx-sales.pid'), '999999');
    assert.equal(tenantPid(runDir, 'pbx-sales'), 'None');
});
