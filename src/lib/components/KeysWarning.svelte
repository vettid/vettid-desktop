<script lang="ts">
  // The vault keys' lasting warning (VAULT-MESSAGING §3.4): two copies of
  // the vault rotating (conflict), or keys this desktop can't confirm. Not
  // dismissable: it goes only when the backend stops giving it (a conflict
  // only by pairing again; stale keys at the next confirmed rekey).
  import { keysWarning } from '../stores/session';
  interface Props {
    /** Inline in a page (Settings) rather than a bar across the app. */
    inline?: boolean;
  }
  let { inline = false }: Props = $props();
</script>

{#if $keysWarning}
  <div class="keys-warning" class:conflict={$keysWarning.conflict} class:inline role="alert">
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
  .keys-warning.inline {
    border: 1px solid rgba(255, 170, 0, 0.35);
    border-radius: 8px;
    margin-bottom: 12px;
  }
  .keys-warning.inline.conflict {
    border-color: rgba(244, 67, 54, 0.45);
  }
  .keys-warning p { margin: 0; }
  .keys-warning p.title { font-weight: 600; margin-bottom: 4px; }
</style>
