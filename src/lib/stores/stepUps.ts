// This desktop's requests held for the phone (blocking or removing a
// connection, VAULT-MESSAGING 0.96.0 §6.8), as the backend follows them
// (`step_ups`, src-tauri/src/link/stepup.rs). Ids and states only.
import { writable, get, type Writable } from 'svelte/store';
import { invoke } from '@tauri-apps/api/core';
import type { StepUp } from '../stepUpView.js';

export const stepUpsStore: Writable<StepUp[]> = writable([]);

/** How often the list is read while a request waits (it turns unknown at its time). */
const WHILE_WAITING_MS = 5000;

let reads = 0;
let timer: ReturnType<typeof setTimeout> | null = null;

/** Read the held requests again; the newest read wins. A failed read keeps what was shown. */
export async function refreshStepUps(): Promise<void> {
    const mine = ++reads;
    let next: StepUp[] | null = null;
    try {
        next = await invoke<StepUp[]>('step_ups');
    } catch {
        next = null;
    }
    if (mine !== reads || next === null) return;
    stepUpsStore.set(next);
    if (timer) clearTimeout(timer);
    timer = next.some((s) => s.state === 'waiting') ? setTimeout(() => void refreshStepUps(), WHILE_WAITING_MS) : null;
}

/** Forget a settled outcome once it has been shown. */
export async function dismissStepUp(requestId: string): Promise<void> {
    try {
        await invoke('dismiss_step_up', { requestId });
    } catch {
        // Kept by the backend for a while anyway.
    }
    stepUpsStore.set(get(stepUpsStore).filter((s) => s.request_id !== requestId || s.state === 'waiting'));
}
