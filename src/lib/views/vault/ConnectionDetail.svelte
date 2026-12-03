<script lang="ts">
    // A connection's details, read-only (DESKTOP-REWORK-PLAN Phase 5, 5.2):
    // the fields of `connection.get` (VAULT-MESSAGING §10.4), titled as §10.8
    // says. Only what the last read confirmed is shown: a failed read clears
    // it and shows the backend's text. It reads again when the connection
    // views do (`connectionsReload`, stores/vault.ts).
    import { invoke } from '@tauri-apps/api/core';
    import { untrack } from 'svelte';
    import type { Connection, VaultOpResponse } from '../../connections';
    import { clearSelectedConnection } from '../../stores/navigation';
    import { connectionsReload } from '../../stores/vault';
    import { connectionTitle, secondaryNames, relayHeldText } from '../../connectionView.js';
    import { ikFingerprint } from '../../ikFingerprint.js';
    import Avatar from '../../components/Avatar.svelte';
    import ConfirmDialog from '../../components/ConfirmDialog.svelte';
    import { stepUpsStore, refreshStepUps, dismissStepUp } from '../../stores/stepUps';
    import {
        BLOCK_LABEL, REMOVE_LABEL, OK_LABEL, ON_YOUR_PHONE, NOTE_LABEL, NOTE_MAX_BYTES,
        confirmTitle, confirmBody, doneText, latestFor, actionsOpen, stepUpLine, noteToSend,
        type StepUpKind,
    } from '../../stepUpView.js';

    interface Props {
        connection: Connection;
        // Back action. Defaults to clearing the selection (→ list) when
        // used standalone.
        onBack?: () => void;
        /** Hide the local identity header when embedded in
         *  ConnectionWorkspace, which owns the workspace header. */
        compact?: boolean;
    }

    let { connection, onBack, compact = false }: Props = $props();
    const handleBack = (): void => (onBack ?? clearSelectedConnection)();

    /** What the last `connection.get` confirmed; `null` before it or after a failure. */
    let detail = $state<Connection | null>(null);
    let loading = $state(false);
    let error = $state('');

    /** Counts reads: only the latest one's answer is applied. */
    let seq = 0;

    async function refreshDetail(id: string) {
        const mine = ++seq;
        // Another connection's details never stay on screen while this one loads.
        if (detail?.id !== id) detail = null;
        loading = true;
        let next: Connection | null = null;
        let err = '';
        try {
            const resp: VaultOpResponse<Connection> = await invoke('get_connection', { connectionId: id });
            if (resp.success && resp.data) next = resp.data;
            else err = resp.error ?? '';
        } catch (e) {
            err = String(e);
        }
        if (mine !== seq) return;
        detail = next;
        error = err;
        loading = false;
    }

    // The list replaces the selected connection with its new copy on each
    // read: the same id and reload count is not read twice.
    let lastRead = '';
    $effect(() => {
        const id = connection.id;
        // Read again whenever the connection views do.
        const key = `${id}\n${$connectionsReload}`;
        if (key === lastRead) return;
        lastRead = key;
        untrack(() => void refreshDetail(id));
    });

    /** §10.8: the fingerprint of the `ik` the last read confirmed; `null`
     *  while it is worked out, or when that `ik` is not 32 bytes of base64. */
    let fingerprint = $state<string | null>(null);
    let fpSeq = 0;
    let detailIk = $derived(detail?.ik);
    $effect(() => {
        const ik = detailIk;
        const mine = ++fpSeq;
        fingerprint = null;
        if (!ik) return;
        ikFingerprint(ik).then(
            (fp) => { if (mine === fpSeq) fingerprint = fp; },
            () => {},
        );
    });

    // Blocking or removing (VAULT-MESSAGING 0.96.0 §6.8): held by the vault
    // for the phone. What is shown comes from the backend's held requests;
    // "done" only on the vault's `ok`.
    let confirming = $state<StepUpKind | null>(null);
    let confirmOpen = $state(false);
    let note = $state('');
    let sending = $state(false);
    /** A send's own answer when it isn't a held request (refused, unconfirmed, done at once). */
    let sendLine = $state<{ text: string; tone: string } | null>(null);
    let held = $derived(latestFor($stepUpsStore, connection.id));
    let line = $derived(held ? stepUpLine(held, connectionTitle(detail ?? connection)) : null);
    let canAct = $derived(!sending && actionsOpen($stepUpsStore, connection.id));
    let noteOk = $derived(noteToSend(note) !== false);

    function ask(kind: StepUpKind) {
        sendLine = null;
        confirming = kind;
        confirmOpen = true;
    }

    async function send() {
        const kind = confirming;
        if (!kind || sending) return;
        const n = noteToSend(note);
        if (kind === 'block.add' && n === false) return;
        sending = true;
        sendLine = null;
        const title = connectionTitle(detail ?? connection);
        try {
            const resp: VaultOpResponse<unknown> =
                kind === 'block.add'
                    ? await invoke('block_connection', { connectionId: connection.id, note: n || null })
                    : await invoke('remove_connection', { connectionId: connection.id });
            if (resp.success) sendLine = { text: doneText(kind, title), tone: 'done' };
            else if (resp.error_code !== 'waiting') sendLine = { text: resp.error ?? '', tone: 'not_done' };
            if (resp.error_code === 'waiting') note = '';
        } catch (e) {
            sendLine = { text: String(e), tone: 'not_done' };
        }
        sending = false;
        await refreshStepUps();
    }

    function when(iso: string | undefined): string {
        if (!iso) return '';
        const t = new Date(iso);
        return Number.isNaN(t.getTime()) ? '' : t.toLocaleString();
    }
</script>

<div class="detail">
    {#if !compact}
        <header class="bar">
            <button class="back" onclick={handleBack} aria-label="Back">←</button>
            <h3><bdi>{connectionTitle(detail ?? connection)}</bdi></h3>
        </header>
    {/if}

    {#if line && held}
        <div class="stepup {line.tone}" role="status">
            {#if line.busy}<span class="spinner" aria-hidden="true"></span>{/if}
            <span class="text">{line.text}</span>
            {#if !line.busy}
                <button class="ok" onclick={() => dismissStepUp(held.request_id)}>{OK_LABEL}</button>
            {/if}
        </div>
    {:else if sendLine}
        <div class="stepup {sendLine.tone}" role="status"><span class="text">{sendLine.text}</span></div>
    {/if}

    {#if loading && !detail}
        <div class="status">Loading…</div>
    {:else if error}
        <div class="status error">{error}</div>
    {:else if detail}
        {@const title = connectionTitle(detail)}
        <div class="scroll">
            {#if detail.relay_held}
                <div class="held">{relayHeldText(title)}</div>
            {/if}

            <section class="card">
                <h4>Profile</h4>
                <div class="profile-head">
                    <Avatar name={title} size={64} />
                    <div class="profile-id">
                        <div class="full-name"><bdi>{title}</bdi></div>
                        {#each secondaryNames(detail) as s}
                            <div class="sub"><bdi>{s}</bdi></div>
                        {/each}
                    </div>
                </div>
            </section>

            <section class="card">
                <h4>Connection</h4>
                <dl class="fields">
                    {#if fingerprint}
                        <dt>Vault key fingerprint</dt>
                        <dd class="fp">{fingerprint}</dd>
                    {/if}
                    {#if when(detail.created_at)}
                        <dt>Created</dt>
                        <dd>{when(detail.created_at)}</dd>
                    {/if}
                    {#if when(detail.last_active_at)}
                        <dt>Last active</dt>
                        <dd>{when(detail.last_active_at)}</dd>
                    {/if}
                    {#if detail.note}
                        <dt>Note</dt>
                        <dd class="note">{detail.note}</dd>
                    {/if}
                    {#if detail.tags?.length}
                        <dt>Tags</dt>
                        <dd>{detail.tags.join(', ')}</dd>
                    {/if}
                </dl>
            </section>

            <section class="card manage">
                <label class="note">
                    <span>{NOTE_LABEL}</span>
                    <input type="text" bind:value={note} disabled={!canAct} />
                </label>
                {#if !noteOk}<div class="hint error">At most {NOTE_MAX_BYTES} bytes.</div>{/if}
                <div class="actions">
                    <button class="danger" disabled={!canAct || !noteOk} onclick={() => ask('block.add')}>{BLOCK_LABEL}</button>
                    <button class="danger" disabled={!canAct} onclick={() => ask('connection.remove')}>{REMOVE_LABEL}</button>
                </div>
                <div class="hint">{ON_YOUR_PHONE}</div>
            </section>
        </div>
    {/if}
</div>

<ConfirmDialog
    bind:open={confirmOpen}
    title={confirming ? confirmTitle(confirming, connectionTitle(detail ?? connection)) : ''}
    message={confirming ? confirmBody(confirming, connectionTitle(detail ?? connection)) : ''}
    confirmLabel={confirming === 'block.add' ? BLOCK_LABEL : REMOVE_LABEL}
    tone="danger"
    onConfirm={() => void send()}
/>

<style>
    .stepup {
        display: flex;
        align-items: center;
        gap: 10px;
        border-radius: 8px;
        padding: 10px 14px;
        margin: 12px 0;
        font-size: 0.9em;
        border: 1px solid var(--border);
    }
    .stepup .text { flex: 1; }
    .stepup.waiting { background: rgba(255, 152, 0, 0.1); border-color: rgba(255, 152, 0, 0.3); }
    .stepup.done { background: rgba(76, 175, 80, 0.1); border-color: rgba(76, 175, 80, 0.3); }
    .stepup.not_done, .stepup.unknown { background: rgba(230, 81, 0, 0.12); border-color: rgba(230, 81, 0, 0.35); }
    .stepup .ok, .manage button {
        background: none;
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 4px 12px;
        cursor: pointer;
        color: inherit;
    }
    .manage button.danger { color: var(--danger); border-color: var(--danger); }
    .manage button:disabled { opacity: 0.5; cursor: default; }
    .manage .actions { display: flex; gap: 10px; margin: 10px 0 6px; }
    .manage .note { display: flex; flex-direction: column; gap: 4px; font-size: 0.85em; color: var(--text-secondary); }
    .manage .note input { padding: 6px 8px; border: 1px solid var(--border); border-radius: 4px; background: transparent; color: inherit; }
    .hint { font-size: 0.8em; color: var(--text-secondary); }
    .hint.error { color: var(--danger); }
    .spinner {
        width: 14px;
        height: 14px;
        border: 2px solid rgba(255, 152, 0, 0.3);
        border-top-color: rgba(255, 152, 0, 0.9);
        border-radius: 50%;
        animation: spin 1s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }

    .detail { height: 100%; display: flex; flex-direction: column; }
    .bar {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 0 0 12px;
        border-bottom: 1px solid var(--border);
    }
    .bar h3 { margin: 0; flex: 1; }
    .back {
        background: none;
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 4px 10px;
        cursor: pointer;
        color: inherit;
    }

    .scroll { flex: 1; overflow-y: auto; padding-top: 12px; }
    .status { padding: 24px; text-align: center; color: var(--text-secondary); }
    .status.error { color: var(--danger); }

    .held {
        background: rgba(230, 81, 0, 0.12);
        border: 1px solid rgba(230, 81, 0, 0.35);
        border-radius: 8px;
        padding: 10px 14px;
        margin-bottom: 12px;
        font-size: 0.9em;
    }

    .card {
        background: var(--surface, #1a1a1a);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 16px;
        margin-bottom: 12px;
    }
    .card h4 { margin: 0 0 12px; font-size: 0.85em; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-secondary); }

    .profile-head { display: flex; gap: 14px; align-items: center; }
    .full-name { font-size: 1.1em; font-weight: 500; }
    .sub { font-size: 0.85em; color: var(--text-secondary); margin-top: 2px; }

    .fields { display: grid; grid-template-columns: minmax(110px, auto) 1fr; gap: 6px 14px; margin: 0; }
    .fields dt { color: var(--text-secondary); font-size: 0.85em; }
    .fields dd { margin: 0; font-size: 0.9em; word-break: break-word; }
    .note { white-space: pre-wrap; }
    .fp { font-family: ui-monospace, Consolas, monospace; }
</style>
