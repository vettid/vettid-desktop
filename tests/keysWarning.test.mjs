// The vault keys' warning from the backend to the screen
// (src/lib/keysWarning.js, src/App.svelte; VAULT-MESSAGING §3.4). Run with
// `npm test`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keysWarningFrom } from '../src/lib/keysWarning.js';

const CONFLICT = { title: 'Another copy of your vault may be in use', body: 'This desktop was given two different new keys for your vault.' };
const STALE = { title: "This desktop can't confirm your vault's new keys", body: 'It may stop working.' };

test('the store takes the title, the body and the tone the backend gives', () => {
  assert.deepEqual(keysWarningFrom({ keys_warning: CONFLICT, keys_conflict: true }), { ...CONFLICT, conflict: true });
  assert.deepEqual(keysWarningFrom({ keys_warning: STALE, keys_conflict: false }), { ...STALE, conflict: false });
  assert.deepEqual(keysWarningFrom({ keys_warning: STALE }), { ...STALE, conflict: false }, 'no tone given: the milder one');
});

test('no warning given, or a malformed one, is none', () => {
  for (const info of [null, undefined, {}, { keys_warning: null }, { keys_warning: { title: 'x' } }, { keys_warning: { body: 'x' } }]) {
    assert.equal(keysWarningFrom(info), null);
  }
});

test('the app shows the warning as one bar on every view', () => {
  const app = readFileSync(new URL('../src/App.svelte', import.meta.url), 'utf8');
  const markup = app.slice(app.indexOf('</script>'));
  const bars = markup.match(/<KeysWarning\s*\/>/g) ?? [];
  assert.equal(bars.length, 1, 'once');
  // Right under the top bar, before any view is chosen.
  const bar = markup.indexOf('<KeysWarning');
  assert.ok(markup.indexOf('<TopBar') < bar, 'under the top bar');
  assert.ok(bar < markup.indexOf("currentView === 'pairing'"), 'outside the views');
  // Nowhere else (the Danger zone has the bar).
  const settings = readFileSync(new URL('../src/lib/views/Settings.svelte', import.meta.url), 'utf8');
  assert.ok(!settings.includes('KeysWarning'));
});

test('the store is filled from each read, and cleared only with the pairing', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
  const store = read('../src/lib/stores/session.ts');
  const sets = store.match(/keysWarning\.set\([^)]*\)?\)/g) ?? [];
  // Filled from every answer, and cleared when the backend says the desktop
  // isn't paired; never on a failed read (the warning stays as last read).
  assert.deepEqual(sets, ['keysWarning.set(keysWarningFrom(info))', 'keysWarning.set(null)']);
  assert.match(store, /\} else \{\s*\/\/[^\n]*\n\s*keysWarning\.set\(null\);\s*sessionStore\.set\(\{\s*state: 'inactive'/, 'cleared when not registered');
  // A log-out that wiped the pairing clears it, in both places.
  for (const view of ['../src/lib/views/Settings.svelte', '../src/lib/views/SessionExpired.svelte']) {
    assert.match(read(view), /if \(logoutWiped\(result\)\) \{\s*clearKept\(\);\s*keysWarning\.set\(null\);\s*\}/, view);
  }
});
