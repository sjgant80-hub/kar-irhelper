// IR Helper as a cell of the estate genome: its judge (the kernel's own log check), its lane (the kernel's own scope
// check) and its health.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import IR from './ir.mjs';
import { judge, inLane, health } from './genome/cell.mjs';

const { append } = IR;
const seed = JSON.parse(readFileSync(new URL('./seed.json', import.meta.url), 'utf8'));
const NOW = '2026-11-16T12:00:00.000Z';
const SCOPE = { authorizedBy: 'J. Smith, IT director', authorizedAt: '2026-11-16T09:00:00Z', expires: '2026-11-17T09:00:00Z', purpose: 'Suspected compromise of web1', hosts: ['web1', 'WEB2'] };
let LOG = append([], 'scope', { host: 'web1' }, '2026-11-16T12:00:00Z');
LOG = append(LOG, 'collect', { commands: 4 }, '2026-11-16T12:01:00Z');
LOG = append(LOG, 'approve', { proposal: 'F1.2', by: 'J. Smith' }, '2026-11-16T12:05:00Z');
const copy = () => LOG.map((e) => ({ ...e }));

test('judge: the seed cases are the kernel log test — the intact record verifies, the edited one does not', async () => {
  assert.deepEqual(seed.judge.cases.good, { log: LOG });
  assert.equal(await judge(seed.judge.cases.good), 'verified');
  const edited = copy(); edited[1].data = { commands: 5 };
  assert.deepEqual(seed.judge.cases.bad, { log: edited });
  assert.equal(await judge(seed.judge.cases.bad), 'unverified');
});

test('judge: a removal, a reordering, a broken link or a missing anchor is unverified', async () => {
  assert.equal(await judge({ log: [LOG[0], LOG[2]] }), 'unverified');
  assert.equal(await judge({ log: [LOG[1], LOG[0], LOG[2]] }), 'unverified');
  const relinked = copy(); relinked[2].prev = 'x';
  assert.equal(await judge({ log: relinked }), 'unverified');
  assert.equal(await judge({ log: [null] }), 'unverified');
  // the anchor: a hash recorded elsewhere must still be in the chain
  assert.equal(await judge({ log: LOG, anchor: LOG[1].hash }), 'verified');
  assert.equal(await judge({ log: LOG, anchor: '' }), 'verified');   // a blank anchor is no anchor, as the kernel says
  let rewritten = append([], 'scope', { host: 'web1' }, '2026-11-16T12:00:00Z');
  rewritten = append(rewritten, 'collect', { commands: 5 }, '2026-11-16T12:01:00Z');
  rewritten = append(rewritten, 'approve', { proposal: 'F1.2', by: 'J. Smith' }, '2026-11-16T12:05:00Z');
  assert.equal(await judge({ log: rewritten }), 'verified', 'without the anchor a full rewrite passes, as the kernel documents');
  assert.equal(await judge({ log: rewritten, anchor: LOG[1].hash }), 'unverified');
});

test('judge: anything that is not a record is refused', async () => {
  for (const bad of [null, undefined, 'x', 5, {}, [], LOG, { log: 'x' }, { log: {} }, { log: [] }, { log: LOG, anchor: 7 },
    { log: LOG, anchor: null }, { log: LOG, anchor: [LOG[1].hash] }, { record: LOG }]) {
    assert.equal(await judge(bad), 'refused', String(JSON.stringify(bad)));
  }
});

test('lane: a current authorization naming this host is in lane; another host, or a lapsed authorization, is not', async () => {
  assert.equal(await inLane(seed.boundary.inLane), true);
  assert.equal(await inLane(seed.boundary.outOfLane), false);
  assert.equal(seed.boundary.outOfLane.host, 'db9');
  assert.equal(await inLane({ scope: SCOPE, host: 'web2', now: NOW }), true);
  for (const bad of [null, undefined, 'x', 5, {}, [], () => {}, { scope: SCOPE, host: 'web1' }, { scope: SCOPE, now: NOW },
    { host: 'web1', now: NOW }, { scope: SCOPE, host: 'web1', now: '2026-11-17T09:00:00.000Z' },
    { scope: { ...SCOPE, authorizedBy: '' }, host: 'web1', now: NOW }, { scope: { ...SCOPE, hosts: [] }, host: 'web1', now: NOW }]) {
    assert.equal(await inLane(bad), false, String(JSON.stringify(bad)));
  }
});

test('health says what IR Helper cannot measure from inside its repository', async () => {
  assert.deepEqual(await health(), { used: null, dependedOn: null, lastEarned: null });
});
