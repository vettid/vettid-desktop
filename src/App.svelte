<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { get } from 'svelte/store';
  import { invoke } from '@tauri-apps/api/core';
  import { listen } from '@tauri-apps/api/event';
  import { getCurrentWindow } from '@tauri-apps/api/window';

  import {
    sessionStore,
    type SessionState,
    refreshSessionFromBackend,
    endConfirm,
    answerEnd,
    endBusy,
    checkVaultOnFocus,
    listenForVaultChanges,
    declinedNotice,
  } from './lib/stores/session';
  import ConfirmDialog from './lib/components/ConfirmDialog.svelte';
  import { themeStore } from './lib/stores/theme';
  import { initCallListener } from './lib/stores/calls';
  import { initVaultListeners } from './lib/stores/vault';
  import { initNotifications } from './lib/notifications';
  import { resetSecretsUnlock } from './lib/stores/secrets';
  import { pairingHeld } from './lib/stores/navigation';
  import { nextView } from './lib/routing.js';
  import { declinedStep } from './lib/declined.js';

  import Pairing from './lib/views/Pairing.svelte';
  import SessionExpired from './lib/views/SessionExpired.svelte';
  import Session from './lib/views/Session.svelte';
  import Vault from './lib/views/Vault.svelte';
  import Connections from './lib/views/Connections.svelte';
  import Settings from './lib/views/Settings.svelte';
  import TopBar from './lib/components/TopBar.svelte';
  import KeysWarning from './lib/components/KeysWarning.svelte';
  import CallOverlay from './lib/components/CallOverlay.svelte';
  import DataGrantApprovalModal from './lib/components/DataGrantApprovalModal.svelte';
  import { CALLS_ENABLED } from './lib/config/features';

  // Top-level destinations the user navigates between explicitly.
  // Takeover routes (`pairing`, `expired`, `session-detail`) hide the
  // rail entirely — they're full-screen actions, not destinations
  // the user lives in. See DESKTOP-REWORK-PLAN.md §1 for the layout.
  type View =
    | 'loading'
    | 'pairing'
    | 'expired'
    | 'session-detail'
    | 'vault'
    | 'connections'
    | 'settings';

  // Start on a neutral loading view, NOT pairing. On launch the
  // backend has to be queried (registration + auto-unlock + session
  // state) before we know where the user belongs; defaulting to
  // 'pairing' flashed the QR-pair screen at an already-paired user
  // with an active session for the ~1s that took. stateResolved gates
  // the routing effect so it can't route off the store's pre-query
  // 'inactive' placeholder.
  let currentView = $state<View>('loading');
  let stateResolved = $state(false);
  let sessionState: SessionState = $derived($sessionStore);
  let isRegistered = $state(false);
  // The `unlock` command's notice: the saved pairing could not be opened,
  // or it opened but another account can open it too (#24).
  let pairingNotice = $state('');
  // #96: "your phone declined a new session" has its own banner, so it never
  // replaces the one above, and it follows the rule in declined.js: shown
  // only while the session it names is active and before its end time, and
  // gone for good after. A timer removes it at that time even if nothing
  // else changes.
  let declinedText = $state<string | null>(null);
  $effect(() => {
    const n = $declinedNotice;
    const { show, next } = declinedStep(n, sessionState.state, sessionState.expiresAt, Math.floor(Date.now() / 1000));
    declinedText = show;
    if (next !== n) declinedNotice.set(next);
    if (!next) return;
    const t = setTimeout(() => declinedNotice.set(null), Math.max(0, next.until * 1000 - Date.now()));
    return () => clearTimeout(t);
  });
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let unlistenFocus: (() => void) | null = null;
  let unlistenChanges: (() => void) | null = null;

  // #77 (§3.2): End session's confirmation is held here, above the views,
  // so a screen swap (the vault held, locked or unknown) neither closes it
  // nor re-points it. The dialog's own open flag follows the store; a
  // cancel there answers no.
  let endOpen = $state(false);
  $effect(() => {
    endOpen = $endConfirm.open;
  });
  $effect(() => {
    if (!endOpen && get(endConfirm).open) answerEnd(false);
  });

  async function refreshRegistration() {
    try {
      const status: any = await invoke('get_status');
      isRegistered = !!status?.is_registered;
    } catch {
      isRegistered = false;
    }
  }

  /**
   * If the desktop is paired (credentials on disk) but the in-memory
   * state is empty, auto-unlock it. The data key is unwrapped by the
   * platform protector (DPAPI, or the keyring); no user input.
   */
  async function autoUnlockIfNeeded() {
    if (!isRegistered) return;
    try {
      const result = await invoke<{ unlocked: boolean; notice?: string | null }>('unlock');
      if (result?.notice) {
        pairingNotice = result.notice;
      }
      // Always: unlock may have removed a pairing (an earlier build's, or
      // one the vault removed) with or without a notice.
      await refreshRegistration();
    } catch (e) {
      console.warn('Auto-unlock failed:', e);
      // Owner-approved text (#97, 2026-11-06): the same as the backend's
      // UNLOCK_FAILED_NOTICE (quit and reopen first).
      pairingNotice = "This desktop couldn't open its saved pairing. Quit VettID Desktop and open it again: right-click its icon in the system tray or menu bar and choose Quit, or sign out of your computer and back in. If it keeps happening, remove this desktop on your phone; then, in Settings, open Danger zone and choose Log out this desktop, and pair again.";
    }
  }

  onMount(async () => {
    initVaultListeners();
    // What the backend's background refresh found (the vault refused or
    // removed this desktop): shown like the unlock notice.
    listen<string>('vault:notice', async (event) => {
      pairingNotice = event.payload;
      await refreshRegistration();
      await refreshSessionFromBackend();
    });
    initCallListener();
    initNotifications();
    const unsub = themeStore.subscribe(() => {});
    unsub();

    await refreshRegistration();
    await autoUnlockIfNeeded();
    await refreshSessionFromBackend();
    // State is now known — let the routing effect take over from the
    // loading view.
    stateResolved = true;
    pollTimer = setInterval(async () => {
      await refreshRegistration();
      await refreshSessionFromBackend();
    }, 30_000);
    // #77: the backend says at once when the vault's state, or whether a
    // session is live, changes.
    try {
      unlistenChanges = await listenForVaultChanges();
    } catch (e) {
      console.warn('No vault change events:', e);
    }
    // #77 (§3.1): when the window gains focus, the backend reads the
    // vault's status if its word is old (and a sleep it saw is a resume).
    try {
      unlistenFocus = await getCurrentWindow().onFocusChanged(({ payload: focused }) => {
        if (focused) checkVaultOnFocus();
      });
    } catch (e) {
      console.warn('No focus events:', e);
    }
  });

  onDestroy(() => {
    if (pollTimer) clearInterval(pollTimer);
    unlistenFocus?.();
    unlistenChanges?.();
  });

  // Auto-routing on state transitions. The user can navigate around
  // freely between Vault / Connections / Settings / Session-detail,
  // but state changes (session expires while you're using the app,
  // etc.) flip the view to the takeover that needs attention.
  //
  // `session-detail` is treated as a real destination, not a
  // takeover — the user clicked the pill explicitly to land there,
  // and we keep them there until they navigate away. Same for
  // Settings / Connections / Vault.
  $effect(() => {
    // Hold on the loading view until the launch-time backend queries
    // have resolved — otherwise we'd route off the session store's
    // pre-query 'inactive' placeholder and flash the pairing screen.
    if (!stateResolved) return;

    // The rule is in lib/routing.js (tested there). A pairing under way
    // keeps the pairing view (#79).
    const next = nextView({
      current: currentView,
      session: sessionState.state,
      isRegistered,
      pairingHeld: $pairingHeld,
    });
    if (next !== currentView) currentView = next;

    // Any non-active state means the prior unlock grant (if any) is
    // meaningless — clear the local mirror so the chip doesn't show
    // a stale "Unlocked" reading or carry an old error across a
    // reconnect/end-session cycle.
    if (sessionState.state !== 'active') {
      resetSecretsUnlock();
    }
  });

  /** Session pill click — routes per the state. See plan §1 table. */
  function onSessionPillClick() {
    // #79: a pairing under way isn't left by the top bar either.
    if ($pairingHeld) return;
    switch (sessionState.state) {
      case 'active':
        currentView = 'session-detail';
        break;
      case 'suspended':
      case 'expired':
        currentView = 'expired';
        break;
      case 'revoked':
        // Pairing flow is the path back from a revoke. Settings
        // still has Logout if the user wants a clean wipe first.
        currentView = 'pairing';
        break;
      case 'inactive':
      default:
        currentView = isRegistered ? 'expired' : 'pairing';
        break;
    }
  }

  function onSettingsClick() {
    if ($pairingHeld) return;
    currentView = currentView === 'settings' ? defaultDestination() : 'settings';
  }

  function defaultDestination(): View {
    if (sessionState.state === 'active') return 'connections';
    if (isRegistered) return 'expired';
    return 'pairing';
  }

  /**
   * Global keyboard shortcuts — Cmd (macOS) or Ctrl (Linux) +
   *   1 → Connections, 2 → Vault, , → Settings.
   * The modifier requirement keeps these clear of text entry, so no
   * input-focus guard is needed. Rail destinations are gated on an
   * active session — the same rule the rail itself follows.
   */
  function handleKeydown(e: KeyboardEvent) {
    if (!stateResolved || $pairingHeld) return;
    if (!(e.metaKey || e.ctrlKey) || e.shiftKey || e.altKey) return;
    switch (e.key) {
      case '1':
        if (sessionState.state === 'active') {
          currentView = 'connections';
          e.preventDefault();
        }
        break;
      case '2':
        if (sessionState.state === 'active') {
          currentView = 'vault';
          e.preventDefault();
        }
        break;
      case ',':
        onSettingsClick();
        e.preventDefault();
        break;
    }
  }

  // The rail is only useful when there's an active session — the
  // pre-session takeovers hide it to keep the user's attention on
  // the single thing they need to do.
  // Hidden too while a pairing is held (#79): nothing leaves it.
  let railVisible = $derived(sessionState.state === 'active' && !$pairingHeld);

</script>

<svelte:window onkeydown={handleKeydown} />

<ConfirmDialog
  bind:open={endOpen}
  title="End session?"
  message="You'll start a fresh session from the lock screen — no re-pairing needed on your phone."
  confirmLabel="End session"
  tone="danger"
  onConfirm={() => answerEnd(true)}
/>

{#if $endBusy}
  <!-- End session under way, over every view: the round trip with the
       vault (through the relay) can take a beat, and a screen swap
       meanwhile must not hide it. -->
  <div class="busy-overlay" role="status">
    <div class="loading-spinner"></div>
    <p>Ending your session…</p>
  </div>
{/if}

{#if currentView === 'loading'}
  <!-- Launch-time takeover while we query the backend for registration
       + session state. Replaces the old pairing-screen flash. -->
  <div class="loading-screen">
    <div class="loading-spinner"></div>
    <p>Checking your vault session…</p>
  </div>
{:else}
<div class="app">
  <TopBar
    onSessionClick={onSessionPillClick}
    onSettingsClick={onSettingsClick}
    isSettingsActive={currentView === 'settings'}
  />
  <KeysWarning />

  {#if pairingNotice}
    <div class="pairing-notice" role="alert">
      <p>{pairingNotice}</p>
      <button onclick={() => pairingNotice = ''}>Dismiss</button>
    </div>
  {/if}
  {#if declinedText}
    <div class="pairing-notice" role="status">
      <p>{declinedText}</p>
      <button onclick={() => declinedNotice.set(null)}>Dismiss</button>
    </div>
  {/if}

  <div class="body">
    {#if railVisible}
      <nav class="rail">
        <button
          class="rail-item"
          class:active={currentView === 'connections'}
          onclick={() => currentView = 'connections'}
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="9" cy="7" r="3" />
            <circle cx="17" cy="17" r="3" />
            <path d="M9 10v4a3 3 0 0 0 3 3h2" />
          </svg>
          <span>Connections</span>
        </button>
        <button
          class="rail-item"
          class:active={currentView === 'vault'}
          onclick={() => currentView = 'vault'}
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="3" width="18" height="18" rx="2" />
            <circle cx="12" cy="12" r="3" />
          </svg>
          <span>Vault</span>
        </button>
      </nav>
    {/if}

    <main class="content">
      {#if currentView === 'pairing'}
        <Pairing />
      {:else if currentView === 'expired'}
        <SessionExpired />
      {:else if currentView === 'vault'}
        <Vault />
      {:else if currentView === 'connections'}
        <Connections />
      {:else if currentView === 'session-detail'}
        <Session />
      {:else if currentView === 'settings'}
        <Settings />
      {/if}
    </main>
  </div>

  <!-- Global call overlay — gated behind CALLS_ENABLED until SFrame
       interop with Android is verified end-to-end. Until then, no
       UI surfaces for incoming or outgoing calls. -->
  {#if CALLS_ENABLED}
    <CallOverlay />
  {/if}

  <!-- Global data-grant approval modal — auto-appears when a peer
       sends an incoming grant request. -->
  {#if sessionState.state === 'active'}
    <DataGrantApprovalModal />
  {/if}
</div>
{/if}

<style>
  .app {
    display: flex;
    flex-direction: column;
    height: 100vh;
  }
  .loading-screen {
    height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    background: var(--bg, #0e0e12);
    color: var(--text-muted, #888);
    font-size: 0.9rem;
  }
  .loading-spinner {
    width: 28px;
    height: 28px;
    border: 3px solid rgba(255, 255, 255, 0.1);
    border-top-color: var(--accent, #6b8afd);
    border-radius: 50%;
    animation: app-spin 0.9s linear infinite;
  }
  @keyframes app-spin {
    to { transform: rotate(360deg); }
  }
  .busy-overlay {
    position: fixed;
    inset: 0;
    z-index: 50;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    background: var(--bg, #0e0e12);
    color: var(--text, #e8e8ea);
    font-size: 0.95rem;
  }
  .pairing-notice {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 12px 20px;
    background: rgba(255, 170, 0, 0.12);
    border-bottom: 1px solid rgba(255, 170, 0, 0.35);
    color: var(--text, #eee);
    font-size: 0.9rem;
  }
  .pairing-notice p { flex: 1; margin: 0; }
  .pairing-notice button {
    background: transparent;
    color: var(--text-muted, #aaa);
    border: 1px solid rgba(255, 255, 255, 0.15);
    border-radius: 6px;
    padding: 6px 12px;
    cursor: pointer;
  }
  .body {
    flex: 1;
    display: flex;
    overflow: hidden;
  }

  .rail {
    width: 84px;
    background: var(--surface);
    border-right: 1px solid rgba(255, 255, 255, 0.05);
    padding: 12px 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rail-item {
    background: none;
    border: none;
    color: var(--text-muted);
    padding: 12px 4px;
    border-radius: 8px;
    cursor: pointer;
    font-size: 0.7rem;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    transition: background 0.15s, color 0.15s;
  }
  .rail-item:hover {
    background: rgba(255, 255, 255, 0.05);
    color: var(--text);
  }
  .rail-item.active {
    color: var(--accent);
    background: var(--accent-muted);
  }
  .content {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
  }
</style>
