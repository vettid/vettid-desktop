// The vault keys' lasting warning (VAULT-MESSAGING §3.4) as the session
// store keeps it, kept free of Svelte and Tauri for `npm test`.

/**
 * The warning a `get_session_info` answer gives: its title and body, and
 * whether it is the conflict (the stronger tone); null when it gives none.
 * @param {{ keys_warning?: { title: string, body: string } | null, keys_conflict?: boolean } | null | undefined} info
 * @returns {{ title: string, body: string, conflict: boolean } | null}
 */
export function keysWarningFrom(info) {
  const w = info?.keys_warning;
  if (!w || typeof w.title !== 'string' || typeof w.body !== 'string') return null;
  return { title: w.title, body: w.body, conflict: !!info?.keys_conflict };
}
