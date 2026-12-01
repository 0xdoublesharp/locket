// Behavior tests for the Locket VS Code status-bar controller.
//
// Drive `LocketStatusBarController` against a real `AgentClient`
// connected to a fake agent socket. Each test scripts the responses
// the agent emits and asserts the resulting status-bar plans, the
// reconnect bookkeeping, and the `CancelSubscription` RPC sent on
// dispose. The host abstraction (`StatusBarHost`) lets the test stub
// `setTimeout`/`clearTimeout` so the backoff schedule is observable
// without sleeping.

import { mkdtemp, rm } from 'node:fs/promises';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import assert from 'node:assert/strict';

import { AgentClient, AgentClientError, RequestEnvelope, StatusEvent, StatusPayload } from './agentClient';
import type { StatusBarHost } from './statusBar';
import { StatusBarPlan } from './statusBarModel';

interface ScheduledTimer {
  readonly handle: number;
  readonly handler: () => void;
  readonly delay: number;
}

interface RecordingHost extends StatusBarHost {
  readonly plans: StatusBarPlan[];
  readonly timers: ScheduledTimer[];
  readonly cleared: number[];
  shown: boolean;
  itemDisposed: boolean;
  fireNextTimer: () => void;
}

function recordingHost(): RecordingHost {
  const plans: StatusBarPlan[] = [];
  const timers: ScheduledTimer[] = [];
  const cleared: number[] = [];
  let nextHandle = 1;
  const host: RecordingHost = {
    plans,
    timers,
    cleared,
    shown: false,
    itemDisposed: false,
    showItem: () => {
      host.shown = true;
    },
    apply: (plan) => {
      plans.push(plan);
    },
    setTimeout: (handler, delay) => {
      const handle = nextHandle;
      nextHandle += 1;
      timers.push({ handle, handler, delay });
      return handle;
    },
    clearTimeout: (handle) => {
      cleared.push(handle as number);
    },
    disposeItem: () => {
      host.itemDisposed = true;
    },
    fireNextTimer: () => {
      const next = timers.shift();
      assert.ok(next, 'no scheduled timer to fire');
      next.handler();
    },
  };
  return host;
}

test('status bar controller module loads under plain Node', async () => {
  const statusBar = await loadStatusBarModule();

  assert.equal(typeof statusBar.LocketStatusBarController, 'function');
});

test('Windows polls the agent status and stops when the badge is disposed', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  let lockState: StatusPayload['lock_state'] = 'unlocked';
  const status = t.mock.method(client, 'status', async (): Promise<StatusPayload> => ({
    lock_state: lockState, live_grant_count: 0, agent_version: 'fixture',
  }));
  const subscribe = t.mock.method(client, 'subscribeStatus', async () => {
    throw AgentClientError.protocol('status streams require a Unix socket');
  });
  const invoke = t.mock.method(client, 'invoke', async () => null);
  const host = recordingHost();
  const controller = new LocketStatusBarController(client, host, 'win32');
  t.after(() => controller.dispose());

  controller.start();
  await setImmediate();
  assert.equal(host.plans.at(-1)?.text, '$(key) Locket');
  assert.equal(host.timers[0]?.delay, 1000);

  lockState = 'locked';
  host.fireNextTimer();
  await setImmediate();
  assert.equal(host.plans.at(-1)?.text, '$(lock) Locket');
  assert.equal(host.timers[0]?.delay, 1000);

  controller.dispose();
  assert.equal(host.itemDisposed, true);
  assert.deepEqual(host.cleared, [host.timers[0]?.handle]);
  host.fireNextTimer(); // A callback already queued when the timer was cleared.
  assert.equal(status.mock.callCount(), 2);
  assert.equal(subscribe.mock.callCount(), 0);
  assert.equal(invoke.mock.callCount(), 0);
});

test('Windows backs off when polling fails and discards a pending result on disposal', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  let statusPromise = Promise.resolve<StatusPayload>({
    lock_state: 'unlocked', live_grant_count: 0, agent_version: 'fixture',
  });
  let available = false;
  const status = t.mock.method(client, 'status', async () => {
    if (!available) {
      throw AgentClientError.unavailable('agent disconnected');
    }
    return statusPromise;
  });
  t.mock.method(client, 'subscribeStatus', async () => {
    throw AgentClientError.protocol('status streams require a Unix socket');
  });
  t.mock.method(client, 'invoke', async () => null);
  const onReconnect = t.mock.fn();
  const host = Object.assign(recordingHost(), { onReconnect });
  const controller = new LocketStatusBarController(client, host, 'win32');
  t.after(() => controller.dispose());

  controller.start();
  for (const delay of [500, 1000, 2000]) {
    await setImmediate();
    assert.equal(host.plans.at(-1)?.background, 'warning');
    assert.equal(host.timers[0]?.delay, delay);
    assert.equal(onReconnect.mock.callCount(), 0);
    available = delay === 2000;
    host.fireNextTimer();
  }
  await setImmediate();
  assert.equal(host.plans.at(-1)?.text, '$(key) Locket');
  assert.equal(host.timers[0]?.delay, 1000);
  assert.equal(onReconnect.mock.callCount(), 1);

  host.fireNextTimer();
  await setImmediate();
  assert.equal(onReconnect.mock.callCount(), 1);

  let finishPoll: ((status: StatusPayload) => void) | undefined;
  statusPromise = new Promise((resolve) => { finishPoll = resolve; });
  host.fireNextTimer();
  await setImmediate();
  assert.equal(status.mock.callCount(), 6);
  assert.deepEqual(host.timers, []);
  controller.dispose();
  assert.ok(finishPoll);
  finishPoll({ lock_state: 'locked', live_grant_count: 0, agent_version: 'fixture' });
  await setImmediate();
  assert.equal(host.plans.at(-1)?.text, '$(key) Locket');
  assert.deepEqual(host.timers, []);
  assert.equal(onReconnect.mock.callCount(), 1);
});

test('controller subscribes to SubscribeStatus and renders status events', async () => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const { socketPath, cleanup } = await temporarySocketPath();
  const observed: RequestEnvelope[] = [];
  const server = net.createServer((socket) => {
    socket.on('data', (frame: Buffer) => {
      const request = decodeRequest(frame);
      observed.push(request);
      if (request.kind === 'SubscribeStatus') {
        socket.write(
          encodeResponse({
            v: 1,
            id: request.id,
            ok: true,
            payload: {
              kind: 'status',
              sequence: 1,
              lock_state: 'unlocked',
              live_grant_count: 1,
              agent_version: 'test-agent',
              unlock_ttl_seconds: 60,
            },
          }),
        );
      }
    });
  });

  try {
    await listen(server, socketPath);
    const client = new AgentClient({ socketPath, connectTimeoutMs: 500 });
    const host = recordingHost();
    const controller = new LocketStatusBarController(client, host);
    controller.start();

    await waitFor(() => host.plans.length >= 2);
    const connectingPlan = requiredAt(host.plans, 0);
    const statusPlan = requiredAt(host.plans, 1);
    assert.equal(host.shown, true);
    assert.equal(
      connectingPlan.text,
      '$(sync~spin) Locket',
      'first plan is the connecting placeholder',
    );
    assert.equal(statusPlan.text, '$(key) Locket');
    assert.match(statusPlan.tooltip, /unlocked/u);
    assert.match(statusPlan.tooltip, /sequence 1/u);
    const subscribeRequest = observed.find((r) => r.kind === 'SubscribeStatus');
    assert.ok(subscribeRequest, 'controller must send SubscribeStatus');

    controller.dispose();
    assert.equal(host.itemDisposed, true);
  } finally {
    server.close();
    await cleanup();
  }
});

test('heartbeat events refresh the tooltip without flipping the badge text', async () => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const { socketPath, cleanup } = await temporarySocketPath();
  const server = net.createServer((socket) => {
    socket.on('data', (frame: Buffer) => {
      const request = decodeRequest(frame);
      if (request.kind === 'SubscribeStatus') {
        // First a status snapshot, then a heartbeat at the same id.
        socket.write(
          encodeResponse({
            v: 1,
            id: request.id,
            ok: true,
            payload: {
              kind: 'status',
              sequence: 1,
              lock_state: 'unlocked',
              live_grant_count: 0,
              agent_version: 'test-agent',
              unlock_ttl_seconds: 90,
            },
          }),
        );
        socket.write(
          encodeResponse({
            v: 1,
            id: request.id,
            ok: true,
            payload: {
              kind: 'heartbeat',
              sequence: 7,
              lock_state: 'unlocked',
              live_grant_count: 0,
              agent_version: 'test-agent',
              unlock_ttl_seconds: 60,
            },
          }),
        );
      }
    });
  });

  try {
    await listen(server, socketPath);
    const client = new AgentClient({ socketPath, connectTimeoutMs: 500 });
    const host = recordingHost();
    const controller = new LocketStatusBarController(client, host);
    controller.start();

    await waitFor(() => host.plans.length >= 3);
    const status = requiredAt(host.plans, 1);
    const heartbeat = requiredAt(host.plans, 2);
    assert.equal(status.text, '$(key) Locket');
    assert.match(status.tooltip, /locks in 90s/u);
    assert.equal(heartbeat.text, status.text, 'heartbeat must keep the existing badge text');
    assert.equal(heartbeat.background, status.background);
    assert.match(heartbeat.tooltip, /locks in 60s/u);
    assert.match(heartbeat.tooltip, /last seen sequence 7/u);

    controller.dispose();
  } finally {
    server.close();
    await cleanup();
  }
});

test('controller schedules a reconnect with backoff after the stream errors', async () => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const { socketPath, cleanup } = await temporarySocketPath();
  let connections = 0;
  const server = net.createServer((socket) => {
    connections += 1;
    socket.once('data', (frame: Buffer) => {
      const request = decodeRequest(frame);
      if (connections === 1) {
        // First connection: drop after subscribe to force a reconnect.
        socket.destroy();
        return;
      }
      // Second connection: serve a successful status snapshot.
      socket.write(
        encodeResponse({
          v: 1,
          id: request.id,
          ok: true,
          payload: {
            kind: 'status',
            sequence: 5,
            lock_state: 'locked',
            live_grant_count: 0,
            agent_version: 'test-agent',
          },
        }),
      );
    });
  });

  try {
    await listen(server, socketPath);
    const client = new AgentClient({ socketPath, connectTimeoutMs: 500 });
    const host = recordingHost();
    const controller = new LocketStatusBarController(client, host);
    controller.start();

    await waitFor(() => host.timers.length >= 1);
    assert.equal(
      requiredAt(host.timers, 0).delay,
      500,
      'first reconnect uses the 500ms base delay',
    );
    // Plan history should include the connecting placeholder followed
    // by the unavailable warning before the reconnect runs.
    assert.ok(
      host.plans.some((plan) => plan.background === 'warning'),
      'expected an unavailable warning plan before reconnect',
    );

    host.fireNextTimer();
    await waitFor(() => host.plans.some((plan) => plan.text === '$(lock) Locket'));
    assert.equal(connections, 2, 'reconnect attempt must open a fresh socket');

    controller.dispose();
  } finally {
    server.close();
    await cleanup();
  }
});

test('backoff grows until a connected agent sends a status event', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  let receiveStatus: ((event: StatusEvent) => void) | undefined;
  let closeStream: ((error: AgentClientError) => void) | undefined;
  t.mock.method(client, 'subscribeStatus', async (
    onEvent: (event: StatusEvent) => void, onError: (error: AgentClientError) => void,
  ) => {
    receiveStatus = onEvent;
    closeStream = onError;
    return { dispose: () => undefined };
  });
  t.mock.method(client, 'invoke', async () => undefined);
  const host = recordingHost();
  const controller = new LocketStatusBarController(client, host);
  t.after(() => controller.dispose());
  controller.start();

  for (const delay of [500, 1000, 2000]) {
    await setImmediate();
    assert.ok(closeStream);
    closeStream(AgentClientError.unavailable('closed before status'));
    assert.equal(host.timers[0]?.delay, delay);
    host.fireNextTimer();
  }

  await setImmediate();
  assert.ok(receiveStatus);
  receiveStatus({
    kind: 'status', sequence: 1, lock_state: 'locked', live_grant_count: 0, agent_version: 'fixture',
  });
  assert.ok(closeStream);
  closeStream(AgentClientError.unavailable('closed after status'));
  assert.equal(host.timers[0]?.delay, 500);
});

test('dispose sends CancelSubscription and tears down the stream', async () => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const { socketPath, cleanup } = await temporarySocketPath();
  const observed: string[] = [];
  const server = net.createServer((socket) => {
    socket.on('data', (frame: Buffer) => {
      const request = decodeRequest(frame);
      observed.push(request.kind);
      if (request.kind === 'SubscribeStatus') {
        socket.write(
          encodeResponse({
            v: 1,
            id: request.id,
            ok: true,
            payload: {
              kind: 'status',
              sequence: 1,
              lock_state: 'unlocked',
              live_grant_count: 0,
              agent_version: 'test-agent',
            },
          }),
        );
      }
      if (request.kind === 'CancelSubscription') {
        socket.end(
          encodeResponse({
            v: 1,
            id: request.id,
            ok: true,
            payload: null,
          }),
        );
      }
    });
  });

  try {
    await listen(server, socketPath);
    const client = new AgentClient({ socketPath, connectTimeoutMs: 500 });
    const host = recordingHost();
    const controller = new LocketStatusBarController(client, host);
    controller.start();

    await waitFor(() => host.plans.length >= 2);
    controller.dispose();

    await waitFor(() => observed.includes('CancelSubscription'));
    assert.equal(host.itemDisposed, true);
  } finally {
    server.close();
    await cleanup();
  }
});

test('failed subscriptions back off, recover, and ignore a late error after disposal', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  const stream = { dispose: t.mock.fn() };
  const failures = [new Error('ordinary connection failure'), 'unknown failure', AgentClientError.protocol('invalid frame')];
  let signalError: ((error: AgentClientError) => void) | undefined;
  const subscribe = t.mock.method(client, 'subscribeStatus', async (
    onEvent: (event: StatusEvent) => void, onError: (error: AgentClientError) => void,
  ) => {
    if (failures.length > 0) { throw failures.shift(); }
    signalError = onError;
    onEvent({
      kind: 'status', sequence: 1, lock_state: 'locked', live_grant_count: 0, agent_version: 'fixture',
    });
    return stream;
  });
  const cancel = t.mock.method(client, 'invoke', async () => { throw new Error('agent shut down'); });
  const host = recordingHost();
  const controller = new LocketStatusBarController(client, host);
  t.after(() => controller.dispose());
  controller.start();
  for (const delay of [500, 1000, 2000]) {
    await setImmediate();
    assert.equal(host.timers[0]?.delay, delay);
    assert.equal(host.plans.at(-1)?.background, 'warning');
    host.fireNextTimer();
  }
  await setImmediate();
  assert.match(host.plans[3]?.tooltip ?? '', /invalid frame/u);
  assert.equal(host.plans.at(-1)?.text, '$(lock) Locket');
  assert.ok(signalError);
  signalError(AgentClientError.unavailable('disconnected again'));
  assert.equal(host.timers[0]?.delay, 500);

  controller.dispose();
  controller.dispose();
  signalError(AgentClientError.unavailable('late callback'));
  assert.equal(cancel.mock.callCount(), 1);
  assert.deepEqual(host.cleared, [4]);
  assert.equal(host.timers.length, 1);
  host.fireNextTimer(); // A callback already queued when the timer was cleared.
  assert.equal(subscribe.mock.callCount(), 4);
});

test('disposing during a pending subscription closes the stream when it arrives', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  type Stream = { dispose: () => void };
  let finishSubscription: ((stream: Stream) => void) | undefined;
  const pending = new Promise<Stream>((resolve) => { finishSubscription = resolve; });
  t.mock.method(client, 'subscribeStatus', () => pending);
  t.mock.method(client, 'invoke', async () => null);
  const disposeStream = t.mock.fn();
  const host = recordingHost();
  const controller = new LocketStatusBarController(client, host);
  controller.start();
  controller.dispose();
  assert.ok(finishSubscription);
  finishSubscription({ dispose: disposeStream });
  await setImmediate();
  assert.equal(disposeStream.mock.callCount(), 1);
  assert.equal(host.itemDisposed, true);
  assert.deepEqual(host.timers, []);
});

test('a host that tears down the badge while rendering an error does not schedule a retry', async (t) => {
  const { LocketStatusBarController } = await loadStatusBarModule();
  const client = new AgentClient({ socketPath: 'fixture' });
  t.mock.method(client, 'subscribeStatus', async () => { throw AgentClientError.protocol('invalid frame'); });
  t.mock.method(client, 'invoke', async () => null);
  const host = recordingHost();
  const controller = new LocketStatusBarController(client, {
    ...host,
    apply: (plan) => {
      host.apply(plan);
      if (plan.background === 'warning') { controller.dispose(); }
    },
  });
  t.after(() => controller.dispose());
  controller.start();
  await setImmediate();
  assert.equal(host.itemDisposed, true);
  assert.equal(host.plans.at(-1)?.background, 'warning');
  assert.deepEqual(host.timers, []);
});

async function waitFor(condition: () => boolean, timeoutMs = 1500): Promise<void> {
  const start = Date.now();
  while (!condition()) {
    if (Date.now() - start > timeoutMs) {
      throw new Error('waitFor timeout');
    }
    await new Promise((resolve) => globalThis.setTimeout(resolve, 5));
  }
}

async function temporarySocketPath(): Promise<{ socketPath: string; cleanup: () => Promise<void> }> {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'locket-vscode-statusbar-'));
  return {
    socketPath: path.join(directory, 'agent.sock'),
    cleanup: () => rm(directory, { recursive: true, force: true }),
  };
}

function listen(server: net.Server, socketPath: string): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socketPath, () => {
      server.off('error', reject);
      resolve();
    });
  });
}

function decodeRequest(frame: Buffer): RequestEnvelope {
  const length = frame.readUInt32LE(0);
  return JSON.parse(frame.subarray(4, 4 + length).toString('utf8')) as RequestEnvelope;
}

function encodeResponse(response: object): Buffer {
  const payload = Buffer.from(JSON.stringify(response), 'utf8');
  const frame = Buffer.allocUnsafe(4 + payload.length);
  frame.writeUInt32LE(payload.length, 0);
  payload.copy(frame, 4);
  return frame;
}

function loadStatusBarModule(): Promise<typeof import('./statusBar')> {
  return import('./statusBar.js');
}

function requiredAt<T>(values: ReadonlyArray<T>, index: number): T {
  const value = values[index];
  if (value === undefined) {
    assert.fail(`expected value at index ${index.toString()}`);
  }
  return value;
}
