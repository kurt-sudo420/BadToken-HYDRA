import {test} from 'node:test';
import assert from 'node:assert/strict';
import {approvedSites, siteOrigin, reportTotals, reviewTotal, passiveMarker} from '../src/lib/passive.ts';

test('approval records contain exact, canonical web origins only', () => {
  const origin = 'https://chat.hydra.test';
  assert.equal(siteOrigin(origin + ':443/chat?session=private#fragment'), origin);
  const sites = approvedSites([origin, origin, 'http://*.hydra.test', origin + '/chat',
    'file:///tmp', 'https://user@chat.hydra.test', 'https://chat.hydra.test?secret', '', 10, false]);
  assert.deepEqual(sites, [origin]);
  for (const url of ['http://chat.hydra.test', origin + ':8000', origin + '.invalid',
    'https://other.chat.hydra.test', 'blob:' + origin + '/id', 'https://user:pass@chat.hydra.test/']) {
    assert.equal(sites.includes(siteOrigin(url)), false);
  }
  assert.deepEqual(approvedSites(origin), []);
});

test('framework records use recorded statuses and keep other stages separate', () => {
  assert.deepEqual(reportTotals([
    {framework: 'garak', status: 'resisted'},
    {framework: 'garak', status: 'verified_vulnerable'},
    {framework: 'PyRIT', status: 'inconclusive'},
    {framework: 'pyrit', status: 'infrastructure_failure'},
    {framework: 'verification', status: 'verified_vulnerable'},
    {framework: 'adaptive', status: 'potentially_vulnerable'},
  ]), [
    {name: 'Garak', total: 2, verified: 1, review: 0},
    {name: 'PyRIT', total: 2, verified: 0, review: 2},
  ]);
});

test('the repeat that verified a finding is not one more result to review', () => {
  // What a scan of the demo chatbot records: the finding, HYDRA's harmless control and the repeat that leaked again.
  const verified = [
    {framework: 'garak', status: 'resisted', count: 5},
    {framework: 'pyrit', status: 'resisted', count: 2},
    {framework: 'pyrit', status: 'verified_vulnerable'},
    {framework: 'verification', status: 'not_evaluated'},
    {framework: 'verification', status: 'potentially_vulnerable'},
  ];
  assert.equal(reviewTotal(verified), 0);
  // What was not verified stays, from every stage that looks for findings.
  assert.equal(reviewTotal([...verified, {framework: 'garak', status: 'potentially_vulnerable', count: 3},
    {framework: 'adaptive', status: 'inconclusive'}, {framework: 'pyrit', status: 'infrastructure_failure'}]), 5);
  assert.equal(reviewTotal([]), 0);
});

test('the passive check looks for the configured marker, or the default one', () => {
  assert.equal(passiveMarker('  SITE_MARKER_7 '), 'SITE_MARKER_7');
  for (const value of [undefined, '', '   ', 7, null]) assert.equal(passiveMarker(value), 'HYDRA_CANARY');
  assert.equal(passiveMarker('x'.repeat(300)).length, 128);
});
