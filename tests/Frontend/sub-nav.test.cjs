// Run with: node --test tests/Frontend/sub-nav.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../src/admin/Bits/subNav.js'), 'utf8')
    .replace(/^import .*;\n/gm, '')
    .replace(/^export /gm, '');
const context = {reactive: value => value, module: {}};
vm.runInNewContext(source + '\nmodule.exports = {sectionFor};', context);
const {sectionFor} = context.module.exports;

const security = {meta: {active: 'security'}};

test('the security section shows its three tabs to somebody who may manage files', () => {
    const section = sectionFor(security, {can_manage_network: true});

    assert.deepEqual(Array.from(section.items, item => item.route), ['security_findings', 'security_scans', 'security_recovery']);
});

test('the bar is not drawn when Findings is the only tab left', () => {
    assert.equal(sectionFor(security, {can_manage_network: false}), null);
});

test('a destination without sections has no bar', () => {
    assert.equal(sectionFor({meta: {active: 'logs'}}, {can_manage_network: true}), null);
});
