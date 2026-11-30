import { computed, onScopeDispose, ref, watch, type Ref } from 'vue';
import type { AgentStatus } from '../agent/types';
import { formatCountdown, formatDuration } from '../utils/formatTime';

export function useUnlockCountdownDisplay(remainingSeconds: Readonly<Ref<number | null>>) {
  return {
    label: computed(() =>
      remainingSeconds.value === null ? undefined : formatCountdown(remainingSeconds.value),
    ),
    title: computed(() =>
      remainingSeconds.value === null
        ? undefined
        : `Locks in ${formatDuration(remainingSeconds.value)}`,
    ),
    isoDuration: computed(() =>
      remainingSeconds.value === null ? undefined : `PT${remainingSeconds.value}S`,
    ),
  };
}

export function useUnlockCountdown(status: Ref<AgentStatus | null>) {
  const remainingSeconds = ref<number | null>(null);
  let interval: ReturnType<typeof setInterval> | undefined;

  function stop(): void {
    clearInterval(interval);
    interval = undefined;
  }

  watch(
    status,
    (snapshot) => {
      stop();
      remainingSeconds.value = null;
      if (snapshot?.lock_state !== 'unlocked') return;

      const capturedAtMs = Date.now();
      const { unlock_ttl_seconds: ttl, unlocked_until_unix: expiresAt } = snapshot;
      const duration =
        ttl != null && Number.isFinite(ttl) ? ttl : (expiresAt ?? NaN) - capturedAtMs / 1000;
      if (!Number.isFinite(duration)) return;

      let maxElapsedMs = 0;
      function tick(): number {
        maxElapsedMs = Math.max(maxElapsedMs, Date.now() - capturedAtMs);
        const remaining = Math.max(0, Math.ceil(duration - maxElapsedMs / 1000));
        remainingSeconds.value = remaining;
        if (remaining === 0) stop();
        return remaining;
      }

      if (tick() > 0) interval = setInterval(tick, 1000);
    },
    { immediate: true, flush: 'sync' },
  );

  onScopeDispose(stop);
  return { remainingSeconds, ...useUnlockCountdownDisplay(remainingSeconds) };
}
