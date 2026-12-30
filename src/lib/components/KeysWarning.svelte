<script lang="ts">
  // The vault keys' lasting warning (VAULT-MESSAGING §3.4): two copies of
  // the vault rotating (conflict), or keys this desktop can't confirm. A
  // bar on every view. Not dismissable: it goes only when the backend
  // stops giving it (a conflict only by pairing again; stale keys at the
  // next confirmed rekey), or once the desktop is no longer paired.
  import { keysWarning } from '../stores/session';
</script>

{#if $keysWarning}
  <div class="keys-warning" class:conflict={$keysWarning.conflict} role="alert">
    <p class="title">{$keysWarning.title}</p>
    <p>{$keysWarning.body}</p>
  </div>
{/if}

<style>
  .keys-warning {
    padding: 12px 20px;
    background: rgba(255, 170, 0, 0.12);
    border-bottom: 1px solid rgba(255, 170, 0, 0.35);
    color: var(--text, #eee);
    font-size: 0.9rem;
  }
  .keys-warning.conflict {
    background: rgba(244, 67, 54, 0.16);
    border-bottom-color: rgba(244, 67, 54, 0.45);
  }
  .keys-warning p { margin: 0; }
  .keys-warning p.title { font-weight: 600; margin-bottom: 4px; }
</style>
