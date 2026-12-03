// Blocking or removing a connection from a desktop (src/lib/stepUpView.js,
// VAULT-MESSAGING 0.96.0 §6.8): only the backend's `done` is said as done.
// Run with `npm test`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  confirmTitle,
  confirmBody,
  doneText,
  latestFor,
  actionsOpen,
  stepUpLine,
  stepUpsChanged,
  noteToSend,
} from '../src/lib/stepUpView.js';

const FSI = '⁨';
const PDI = '⁩';
const s = (over) => ({ request_id: 'r1', kind: 'block.add', connection_id: 'c-1', until: '2026-12-03T12:00:00Z', state: 'waiting', notice: 'N', ...over });

test('the texts isolate the name, and follow the phone rows', () => {
  assert.equal(confirmTitle('block.add', 'Ada King'), `Block ${FSI}Ada King${PDI}?`);
  assert.equal(confirmTitle('connection.remove', 'Ada King'), `Remove ${FSI}Ada King${PDI}?`);
  assert.ok(confirmBody('block.add', 'Ada').startsWith(`Blocking ends your connection with ${FSI}Ada${PDI}. They can't connect with you again until you unblock them.`));
  assert.ok(confirmBody('connection.remove', 'Ada').startsWith(`Removing ends your connection with ${FSI}Ada${PDI}.`));
  assert.equal(doneText('block.add', 'Ada'), `${FSI}Ada${PDI} is blocked.`);
  assert.equal(doneText('connection.remove', 'Ada'), `${FSI}Ada${PDI} is removed.`);
});

test('only `done` is said as done; every other state is the backend notice', () => {
  assert.deepEqual(stepUpLine(s({ state: 'waiting' }), 'Ada'), { text: 'N', busy: true, tone: 'waiting' });
  assert.equal(stepUpLine(s({ state: 'done' }), 'Ada').tone, 'done');
  for (const state of ['denied', 'approval_timeout', 'ended', 'held', 'not_found', 'vault_error', 'something_new']) {
    const l = stepUpLine(s({ state }), 'Ada');
    assert.deepEqual([l.text, l.busy, l.tone], ['N', false, 'not_done'], state);
  }
  assert.deepEqual(stepUpLine(s({ state: 'unknown' }), 'Ada').tone, 'unknown');
});

test('the newest request for the connection is shown; actions wait while one waits', () => {
  const list = [s({ request_id: 'a', state: 'denied' }), s({ request_id: 'b', connection_id: 'c-2' }), s({ request_id: 'c', state: 'done' })];
  assert.equal(latestFor(list, 'c-1')?.request_id, 'c');
  assert.equal(latestFor(list, 'c-3'), null);
  assert.equal(latestFor(null, 'c-1'), null);
  assert.equal(actionsOpen(list, 'c-1'), true);
  assert.equal(actionsOpen(list, 'c-2'), false, 'c-2 waits');
});

test('held requests are read again on a step_ups entry or a resync', () => {
  assert.equal(stepUpsChanged({ messages: [{ type: 'step_ups' }], resync: false }), true);
  assert.equal(stepUpsChanged({ messages: [], resync: true }), true);
  assert.equal(stepUpsChanged({ messages: [{ type: 'sync.event' }], resync: false }), false);
  assert.equal(stepUpsChanged(null), false);
});

test('a note is trimmed, left out when blank, refused over 256 bytes', () => {
  assert.equal(noteToSend('  spam  '), 'spam');
  assert.equal(noteToSend('   '), null);
  assert.equal(noteToSend('é'.repeat(128)), 'é'.repeat(128), '256 bytes');
  assert.equal(noteToSend('é'.repeat(129)), false, '258 bytes');
});
