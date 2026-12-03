// Blocking or removing a connection from a desktop (VAULT-MESSAGING 0.96.0
// §6.8, §10.4): the vault holds the request until the member approves or
// denies it on a phone. The backend follows each held request
// (`step_ups`, src-tauri/src/link/stepup.rs) and says what the vault
// decided; these rules only word it. Nothing here is shown as done
// unless the backend's state is `done` (the vault's `ok`).
//
// NEW TEXT (owner approval needed): every string below. The bodies follow
// the phone's approved approval rows (#19089) where they fit.

import { inSentence } from './connectionView.js';

/** @typedef {'block.add' | 'connection.remove'} StepUpKind */

/**
 * A held request as the `step_ups` command lists it.
 * @typedef {{ request_id: string, kind: string, connection_id: string | null, until: string, state: string, notice: string }} StepUp
 */

export const BLOCK_LABEL = 'Block';
export const REMOVE_LABEL = 'Remove';
export const OK_LABEL = 'OK';
/** Said under the two buttons. */
export const ON_YOUR_PHONE = 'Blocking or removing a connection is approved on your phone.';
/** The note's label in the block dialog (§10.4: at most 256 bytes). */
export const NOTE_LABEL = 'Note for your phone (optional)';
export const NOTE_MAX_BYTES = 256;

/** The inbound entry after which held requests are read again. */
export const STEP_UPS_TYPE = 'step_ups';

/**
 * The confirmation's title.
 * @param {StepUpKind} kind
 * @param {string} title the connection's §10.8 title (isolated here)
 */
export function confirmTitle(kind, title) {
  const t = inSentence(title);
  return kind === 'block.add' ? `Block ${t}?` : `Remove ${t}?`;
}

/**
 * The confirmation's body: what it does (the phone rows' bodies), then
 * where it is approved.
 * @param {StepUpKind} kind
 * @param {string} title
 */
export function confirmBody(kind, title) {
  title = inSentence(title);
  const what =
    kind === 'block.add'
      ? `Blocking ends your connection with ${title}. They can't connect with you again until you unblock them.`
      : `Removing ends your connection with ${title}.`;
  return `${what} You'll approve this on your phone.`;
}

/**
 * What is said once the vault answered `ok`.
 * @param {string} kind
 * @param {string} title
 */
export function doneText(kind, title) {
  title = inSentence(title);
  return kind === 'block.add' ? `${title} is blocked.` : `${title} is removed.`;
}

/**
 * The newest held request for `connectionId` (the backend lists them in
 * the order they were sent), or `null`.
 * @param {StepUp[] | null | undefined} list
 * @param {string} connectionId
 * @returns {StepUp | null}
 */
export function latestFor(list, connectionId) {
  const mine = (list ?? []).filter((s) => s?.connection_id === connectionId);
  return mine.length ? mine[mine.length - 1] : null;
}

/**
 * Whether Block and Remove are offered for `connectionId`: not while a
 * request for it waits for the phone.
 * @param {StepUp[] | null | undefined} list
 * @param {string} connectionId
 */
export function actionsOpen(list, connectionId) {
  return !(list ?? []).some((s) => s?.connection_id === connectionId && s.state === 'waiting');
}

/**
 * The line shown for a held request: `waiting` is busy; `done` says what
 * was done; any other state is the backend's notice (not done, or not
 * known), never "done".
 * @param {StepUp} s
 * @param {string} title
 * @returns {{ text: string, busy: boolean, tone: 'waiting' | 'done' | 'not_done' | 'unknown' }}
 */
export function stepUpLine(s, title) {
  switch (s.state) {
    case 'waiting':
      return { text: s.notice, busy: true, tone: 'waiting' };
    case 'done':
      return { text: doneText(s.kind, title), busy: false, tone: 'done' };
    case 'unknown':
      return { text: s.notice, busy: false, tone: 'unknown' };
    default:
      return { text: s.notice, busy: false, tone: 'not_done' };
  }
}

/**
 * Whether a `vault:inbound` batch asks for the held requests to be read
 * again: a `step_ups` entry, or a resync.
 * @param {{ messages?: Array<{ type: string }>, resync?: boolean } | null | undefined} batch
 */
export function stepUpsChanged(batch) {
  if (!batch) return false;
  return !!batch.resync || (batch.messages ?? []).some((m) => m?.type === STEP_UPS_TYPE);
}

/**
 * A block's note, as sent: trimmed; `null` when blank. `false` when it is
 * over 256 bytes of UTF-8 (the dialog says so; nothing is sent).
 * @param {string} note
 * @returns {string | null | false}
 */
export function noteToSend(note) {
  const t = (note ?? '').trim();
  if (!t) return null;
  return new TextEncoder().encode(t).length > NOTE_MAX_BYTES ? false : t;
}
