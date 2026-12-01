import {
  computed,
  getCurrentInstance,
  hasInjectionContext,
  inject,
  onScopeDispose,
  provide,
  ref,
  watch,
  type InjectionKey,
  type Ref,
} from 'vue';
import type { AgentStatus } from '../agent/types';
import { formatCountdown, formatDuration } from '../utils/formatTime';

const unlockCountdownHint: InjectionKey<Readonly<Ref<string | undefined>>> = Symbol();

export function useUnlockCountdownDisplay(
  remainingSeconds: Readonly<Ref<number | null>>,
  hint = hasInjectionContext() ? inject(unlockCountdownHint, undefined) : undefined,
) {
  return {
    label: computed(() =>
      remainingSeconds.value === null ? undefined : formatCountdown(remainingSeconds.value),
    ),
    title: computed(() => {
      if (remainingSeconds.value === null) return undefined;
      const duration = formatDuration(remainingSeconds.value);
      return hint?.value ? `Locks in ${duration} (${hint.value})` : `Locks in ${duration}`;
    }),
    isoDuration: computed(() =>
      remainingSeconds.value === null ? undefined : `PT${remainingSeconds.value}S`,
    ),
  };
}

export function useUnlockCountdown(status: Ref<AgentStatus | null>) {
  const remainingSeconds = ref<number | null>(null);
  const hint = computed(() => {
    const idle = status.value?.unlock_idle_seconds;
    const max = status.value?.unlock_max_seconds;
    if (max != null && (idle == null || max <= idle)) return 'max unlock limit';
    if (idle == null) return undefined;
    // The agent reports timer settings and the earlier deadline. When the idle
    // interval is shorter, either deadline can account for the seconds remaining.
    return max == null ? 'renews on secret use' : 'renews on secret use up to the max unlock limit';
  });
  if (getCurrentInstance()) provide(unlockCountdownHint, hint);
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
  return { remainingSeconds, ...useUnlockCountdownDisplay(remainingSeconds, hint) };
}
