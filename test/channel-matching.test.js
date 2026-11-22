'use strict';

const assert = require('assert');
const { matchPjsipChannel, findPjsipChannels, parseConciseChannelLines, resolvePjsipChannelCandidates, dbToAsteriskVolume } = require('../src/index');

console.log('=== Running Channel Matching & Float Volume Conversion Unit Tests ===');

// Test 1: dbToAsteriskVolume float factor conversion
assert.strictEqual(dbToAsteriskVolume(0), 0, '0 dB should be 0 (unity gain)');
assert.strictEqual(dbToAsteriskVolume('0'), 0, 'String "0" should be 0');
assert.strictEqual(dbToAsteriskVolume(3), 1.4125, '+3 dB should be precise factor ~1.4125 (10^(3/20))');
assert.strictEqual(dbToAsteriskVolume(6), 1.9953, '+6 dB should be precise factor ~1.9953 (10^(6/20))');
assert.strictEqual(dbToAsteriskVolume(-3), -1.4125, '-3 dB should be factor -1.4125 (-10^(3/20))');
assert.strictEqual(dbToAsteriskVolume(-6), -1.9953, '-6 dB should be factor -1.9953 (-10^(6/20))');
assert.strictEqual(dbToAsteriskVolume(-12), -3.9811, '-12 dB should be factor -3.9811 (-10^(12/20))');
assert.strictEqual(dbToAsteriskVolume(10), 3.1623, '+10 dB should be factor ~3.1623');
assert.strictEqual(dbToAsteriskVolume(24), 15.8489, '+24 dB should be factor ~15.8489');
assert.strictEqual(dbToAsteriskVolume(30), 31.6228, '+30 dB should be factor ~31.6228');
assert.strictEqual(dbToAsteriskVolume(31.2), 36.3078, '+31.2 dB should be factor ~36.3078');
assert.strictEqual(dbToAsteriskVolume(40), 100, '+40 dB should be factor 100 (10^(40/20))');
assert.strictEqual(dbToAsteriskVolume(42), 125.8925, '+42 dB should be factor ~125.8925');
assert.strictEqual(dbToAsteriskVolume(99), 125.8925, 'Capped at +42 dB max -> factor 125.8925');
assert.strictEqual(dbToAsteriskVolume(-20), -10, '-20 dB should be factor -10 (-10^(20/20))');
assert.strictEqual(dbToAsteriskVolume(-99), -31.6228, 'Capped at -30 dB min -> factor -31.6228');
console.log('✓ dbToAsteriskVolume float conversion passed (+3dB=1.4125, -3dB=-1.4125, +6dB=1.9953, +24dB=15.8489, +42dB=125.8925, -30dB=-31.6228)');

// Test 2: Dongle row with CallerID 150 appears BEFORE PJSIP row
const rowsWithDongleFirst = [
    'Dongle/dongle1-0100000001!macro-dialout-trunk!s!1!Up!Dial!Dongle/dongle1/01281102350!150!!!14!c0356e9c-46ec-4c6e-b6a2-6323a63f848f!1788435876.12!1788435876.11',
    'PJSIP/150-0000002a!from-internal!01281102350!1!Up!AppDial!(Outgoing Line)!150!!!14!c0356e9c-46ec-4c6e-b6a2-6323a63f848f!1788435876.11!1788435876.11'
];
const matched1 = matchPjsipChannel(rowsWithDongleFirst, '150');
assert.strictEqual(matched1, 'PJSIP/150-0000002a', 'Pass 1 must strictly select PJSIP/150-xxxx and ignore preceding Dongle/ row');
console.log('✓ Dongle-first ordering test passed (PJSIP channel correctly prioritized over Dongle row)');

// Test 3: Dongle row appears AFTER PJSIP row
const rowsWithPjsipFirst = [
    'PJSIP/150-0000002b!from-internal!01281102350!1!Up!AppDial!(Outgoing Line)!150!!!14!c0356e9c-46ec-4c6e-b6a2-6323a63f848f!1788435876.11!1788435876.11',
    'Dongle/dongle0-0100000002!macro-dialout-trunk!s!1!Up!Dial!Dongle/dongle0/01281102350!150!!!14!c0356e9c-46ec-4c6e-b6a2-6323a63f848f!1788435876.12!1788435876.11'
];
const matched2 = matchPjsipChannel(rowsWithPjsipFirst, '150');
assert.strictEqual(matched2, 'PJSIP/150-0000002b', 'Must select PJSIP/150-xxxx');
console.log('✓ PJSIP-first ordering test passed');

// Test 4: Multiple calls from different extensions
const multiCallRows = [
    'Dongle/dongle1-0100000003!macro-dialout-trunk!s!1!Up!Dial!Dongle/dongle1/01000000000!151!!!5!!1788435880.1!1788435880.1',
    'PJSIP/151-00000030!from-internal!01000000000!1!Up!AppDial!(Outgoing Line)!151!!!5!!1788435880.1!1788435880.1',
    'PJSIP/150-00000031!from-internal!01281102350!1!Up!AppDial!(Outgoing Line)!150!!!8!!1788435885.1!1788435885.1',
    'Dongle/dongle0-0100000004!macro-dialout-trunk!s!1!Up!Dial!Dongle/dongle0/01281102350!150!!!8!!1788435885.1!1788435885.1'
];
assert.strictEqual(matchPjsipChannel(multiCallRows, '150'), 'PJSIP/150-00000031', 'Must isolate ext 150 in multi-call scenario');
assert.strictEqual(matchPjsipChannel(multiCallRows, '151'), 'PJSIP/151-00000030', 'Must isolate ext 151 in multi-call scenario');
console.log('✓ Multi-call isolation test passed');

// Test 5: No call active or invalid ext
assert.strictEqual(matchPjsipChannel([], '150'), null, 'Empty list must return null');
assert.strictEqual(matchPjsipChannel(multiCallRows, '999'), null, 'Non-existent ext must return null');
console.log('✓ Non-existent extension test passed');

// Test 6: Several PJSIP legs for one extension must never resolve to the first.
const duplicateLegs = [
    'PJSIP/150-00000100!from-internal!100!1!Up!AppDial!(Outgoing Line)!150!!!10!bridge-a!100.1!100.1',
    'PJSIP/150-00000101!from-internal!100!1!Up!AppDial!(Outgoing Line)!150!!!10!bridge-b!101.1!101.1'
];
assert.deepStrictEqual(
    findPjsipChannels(duplicateLegs, '150'),
    ['PJSIP/150-00000100', 'PJSIP/150-00000101'],
    'All active legs must be returned for callId disambiguation'
);
assert.strictEqual(
    matchPjsipChannel(duplicateLegs, '150'),
    null,
    'Multiple legs without callId must be rejected, not resolved to the first'
);
console.log('✓ Ambiguous multi-leg extension test passed');

// Test 7: Direct endpoint matches are authoritative; callerid-only matches are
// not mixed in when a direct channel exists.
const directAndCallerIdLegs = [
    'PJSIP/151-00000110!from-internal!100!1!Up!AppDial!(Outgoing Line)!150!!!10!bridge-c!110.1!110.1',
    'PJSIP/150-00000111!from-internal!100!1!Up!AppDial!(Outgoing Line)!100!!!10!bridge-d!111.1!111.1'
];
assert.deepStrictEqual(
    findPjsipChannels(directAndCallerIdLegs, '150'),
    ['PJSIP/150-00000111'],
    'Direct PJSIP/150 leg must exclude callerid-only fallback legs'
);

// Test 8: Concise rows keep the identity fields used by callId matching.
const parsedRows = parseConciseChannelLines([
    'Output: PJSIP/150-00000112!from-internal!100!1!Up!AppDial!(Outgoing Line)!150!!!3!10!bridge-e!112.1'
]);
assert.deepStrictEqual(parsedRows, [{
    channel: 'PJSIP/150-00000112',
    callerId: '150',
    bridgeId: 'bridge-e',
    uniqueId: '112.1'
}]);
console.log('✓ Channel parse and direct-match tests passed');

console.log('=== ALL UNIT TESTS PASSED SUCCESSFULLY ===');

// Test 9: callId identity is validated even when only one leg exists. A stale
// AGC update must not change a newer call.
(async () => {
    const one = ['PJSIP/150-00000200'];
    const identities = new Map([
        ['PJSIP/150-00000200', { 'SOKRAT_CALL_ID': 'new-call-id', 'CHANNEL(pjsip,call-id)': 'sip-call-id', 'CHANNEL(linkedid)': 'linked-new' }],
    ]);
    const probe = async (channel, variable) => identities.get(channel)?.[variable] ?? null;

    const stale = await resolvePjsipChannelCandidates(one, { extension: '150', callId: 'old-call-id' }, probe);
    assert.deepStrictEqual(stale, {
        success: false,
        code: 'NOT_FOUND',
        error: 'No active channel for extension 150 matches callId',
    }, 'A stale callId must not select the sole newer leg');

    const matching = await resolvePjsipChannelCandidates(one, { extension: '150', callId: 'new-call-id' }, probe);
    assert.deepStrictEqual(matching, { success: true, channel: 'PJSIP/150-00000200' });

    // JsSIP session.id is `call_id + from_tag`; the separate SIP Call-ID must
    // match CHANNEL(pjsip,call-id), and a stale session id must not.
    const sipMatching = await resolvePjsipChannelCandidates(one, {
        extension: '150', callId: 'sip-call-id-from-tag', sipCallId: 'sip-call-id',
    }, probe);
    assert.deepStrictEqual(sipMatching, { success: true, channel: 'PJSIP/150-00000200' });
    const sipStale = await resolvePjsipChannelCandidates(one, {
        extension: '150', callId: 'sip-call-id-from-tag', sipCallId: 'old-sip-call-id',
    }, probe);
    assert.strictEqual(sipStale.code, 'NOT_FOUND');

    const legacy = await resolvePjsipChannelCandidates(one, { extension: '150' }, probe);
    assert.deepStrictEqual(legacy, { success: true, channel: 'PJSIP/150-00000200' });

    const two = ['PJSIP/150-00000201', 'PJSIP/150-00000202'];
    const bothProbe = async () => 'new-call-id';
    const ambiguous = await resolvePjsipChannelCandidates(two, { extension: '150', callId: 'new-call-id' }, bothProbe);
    assert.strictEqual(ambiguous.code, 'AMBIGUOUS');

    const probeFailure = async () => { throw new Error('AMI down'); };
    const unavailable = await resolvePjsipChannelCandidates(one, { extension: '150', callId: 'new-call-id' }, probeFailure);
    assert.strictEqual(unavailable.code, 'AMI_UNAVAILABLE');
    console.log('✓ callId identity resolver tests passed');
})().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
