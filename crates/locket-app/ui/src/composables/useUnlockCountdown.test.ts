import { effectScope, ref } from 'vue';
import { afterEach, beforeEach, it, expect, vi } from 'vitest';
import type { AgentStatus } from '../agent/types';
import { useUnlockCountdown } from './useUnlockCountdown';

const snapshot: AgentStatus = {
  lock_state: 'unlocked',
  project_id: 'private-project',
  profile_name: 'private-profile',
  live_grant_count: 0,
  agent_version: 'fixture',
  unlock_ttl_seconds: 3,
  unlocked_until_unix: 100,
  running_session_count: 0,
  scan_warning_count: 0,
  recent_audit_status: 'unknown',
  pinned_reference_warning_count: 0,
};

let scope: ReturnType<typeof effectScope>;

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(10_000);
  scope = effectScope();
});

afterEach(() => {
  scope.stop();
  vi.useRealTimers();
});

it('prefers the scoped TTL, re-anchors on a fresh snapshot, and stops ticking at zero', () => {
  const status = ref<AgentStatus | null>(snapshot);
  const { remainingSeconds, label, title, isoDuration } = scope.run(() =>
    useUnlockCountdown(status),
  )!;
  expect(remainingSeconds.value).toBe(3);
  expect(vi.getTimerCount()).toBe(1);
  vi.advanceTimersByTime(1000);
  expect([remainingSeconds.value, label.value, title.value, isoDuration.value]).toEqual([
    2,
    '2s',
    'Locks in 2 sec',
    'PT2S',
  ]);

  status.value = { ...snapshot };
  expect(remainingSeconds.value).toBe(3);
  expect(vi.getTimerCount()).toBe(1);
  vi.advanceTimersByTime(3000);
  expect(remainingSeconds.value).toBe(0);
  expect(label.value).toBe('0s');
  expect(vi.getTimerCount()).toBe(0);
});

it('clamps elapsed time when the wall clock moves backward', () => {
  const status = ref<AgentStatus | null>({ ...snapshot, unlock_ttl_seconds: 10 });
  const { remainingSeconds } = scope.run(() => useUnlockCountdown(status))!;
  vi.advanceTimersByTime(3000);
  expect(remainingSeconds.value).toBe(7);
  vi.setSystemTime(11_000);
  vi.advanceTimersByTime(1000);
  expect(remainingSeconds.value).toBe(7);
  vi.advanceTimersByTime(3000);
  expect(remainingSeconds.value).toBe(5);
});

it.each([
  [7200, 43200, 'renews on secret use up to the max unlock limit'],
  [7200, null, 'renews on secret use'],
  [null, 43200, 'max unlock limit'],
  [7200, 7200, 'max unlock limit'],
] as const)(
  'describes renewal and max limits in the title for idle %s and max %s',
  (idle, max, hint) => {
    const status = ref<AgentStatus | null>({
      ...snapshot,
      unlock_idle_seconds: idle,
      unlock_max_seconds: max,
    });
    const { label, title } = scope.run(() => useUnlockCountdown(status))!;
    expect(label.value).toBe('3s');
    expect(title.value).toBe(`Locks in 3 sec (${hint})`);
  },
);

it('uses the absolute expiry when the TTL is missing and skips timers for missing or expired durations', () => {
  const status = ref<AgentStatus | null>({
    ...snapshot,
    unlock_ttl_seconds: null,
    unlocked_until_unix: 12,
  });
  const { remainingSeconds } = scope.run(() => useUnlockCountdown(status))!;
  expect(remainingSeconds.value).toBe(2);
  vi.advanceTimersByTime(1000);
  expect(remainingSeconds.value).toBe(1);

  status.value = { ...status.value!, unlocked_until_unix: null };
  expect(remainingSeconds.value).toBeNull();
  expect(vi.getTimerCount()).toBe(0);

  status.value = { ...status.value!, unlocked_until_unix: 9 };
  expect(remainingSeconds.value).toBe(0);
  expect(vi.getTimerCount()).toBe(0);
});

it('clears countdown state on lock or disconnect and releases the interval on scope disposal', () => {
  const status = ref<AgentStatus | null>(snapshot);
  const { remainingSeconds, label, title, isoDuration } = scope.run(() =>
    useUnlockCountdown(status),
  )!;

  for (const unavailable of [{ ...snapshot, lock_state: 'locked' } as const, null]) {
    status.value = unavailable;
    expect([remainingSeconds.value, label.value, title.value, isoDuration.value]).toEqual([
      null,
      undefined,
      undefined,
      undefined,
    ]);
    expect(vi.getTimerCount()).toBe(0);
    status.value = snapshot;
    expect(vi.getTimerCount()).toBe(1);
  }

  scope.stop();
  expect(vi.getTimerCount()).toBe(0);
});
