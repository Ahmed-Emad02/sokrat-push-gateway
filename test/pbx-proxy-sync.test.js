'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const SCRIPT = path.join(__dirname, '..', 'docker', 'configure-pbx-proxies.py');

// Runs one sync() with a fake nginx; NGINX_TEST_FAIL makes `nginx -t` fail.
function setup() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pbx-proxy-'));
    const bin = path.join(dir, 'bin');
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, 'nginx'),
        '#!/bin/sh\necho "$*" >> "$NGINX_LOG"\n' +
        '[ "$1" = "-t" ] && [ -n "$NGINX_TEST_FAIL" ] && { echo bad >&2; exit 1; }\nexit 0\n',
        { mode: 0o755 });
    const store = path.join(dir, 'control.json');
    const output = path.join(dir, 'pbx.conf');
    const log = path.join(dir, 'nginx.log');
    const setPbx = (pbx) => fs.writeFileSync(store, JSON.stringify({ pbx }));
    const sync = (extra = {}) => execFileSync('python3', ['-c',
        'import importlib.util,sys\n' +
        `s=importlib.util.spec_from_file_location("p", ${JSON.stringify(SCRIPT)})\n` +
        'm=importlib.util.module_from_spec(s); s.loader.exec_module(m)\n' +
        'print("changed" if m.sync() else "same")'], {
        env: {
            ...process.env, ...extra,
            PATH: `${bin}:${process.env.PATH}`,
            CONTROL_DATA_FILE: store, PBX_PROXY_CONFIG: output, NGINX_LOG: log
        },
        encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']
    }).trim().split('\n').pop();
    const nginxCalls = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n') : []);
    return { output, setPbx, sync, nginxCalls };
}

test('sync adds a listener for a PBX added after start and reloads nginx once', () => {
    const t = setup();
    t.setPbx([{ id: 'a', enabled: true, apiURL: 'http://127.0.0.1:23007/' }]);
    assert.equal(t.sync(), 'changed');
    assert.match(fs.readFileSync(t.output, 'utf8'), /listen 39007 ssl;/);
    assert.deepEqual(t.nginxCalls(), ['-t', '-s reload']);

    assert.equal(t.sync(), 'same');
    assert.deepEqual(t.nginxCalls(), ['-t', '-s reload']);

    t.setPbx([
        { id: 'a', enabled: true, apiURL: 'http://127.0.0.1:23007/' },
        { id: 'b', enabled: true, apiURL: 'http://127.0.0.1:23009/' },
        { id: 'c', enabled: false, apiURL: 'http://127.0.0.1:23011/' }
    ]);
    assert.equal(t.sync(), 'changed');
    const conf = fs.readFileSync(t.output, 'utf8');
    assert.match(conf, /39009 23009;/);
    assert.doesNotMatch(conf, /39011/);
});

test('sync keeps the previous config when nginx rejects the new one', () => {
    const t = setup();
    t.setPbx([{ id: 'a', enabled: true, apiURL: 'http://127.0.0.1:23007/' }]);
    t.sync();
    const before = fs.readFileSync(t.output, 'utf8');
    t.setPbx([{ id: 'b', enabled: true, apiURL: 'http://127.0.0.1:23009/' }]);
    assert.equal(t.sync({ NGINX_TEST_FAIL: '1' }), 'same');
    assert.equal(fs.readFileSync(t.output, 'utf8'), before);
    assert.deepEqual(t.nginxCalls(), ['-t', '-s reload', '-t']);
});

test('installer opens the PBX dashboard proxy ports with TLS', () => {
    const installer = fs.readFileSync(path.join(__dirname, '..', 'install.sh'), 'utf8');
    assert.match(installer, /add_firewall_port "39000:39099\/tcp"/);
    assert.match(installer, /add_firewall_port "39100\/tcp"/);
});
