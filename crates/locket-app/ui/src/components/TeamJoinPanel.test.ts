import { afterEach, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import TeamJoinPanel from './TeamJoinPanel.vue';
import type { JoinInvite, JoinInvites } from '../team/join';
import {
  button,
  check,
  click,
  control,
  deferred,
  findNode,
  input,
  mountComponent,
  nodeBy,
  nodeText,
  settle,
} from '../test/renderer';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: () => true }));
const rpc = vi.mocked(invoke);
const hash = Array.from({ length: 32 }, (_, index) => index);
const profiles = [
  { id: 'lk_prof_dev', name: 'dev', dangerous: false },
  { id: 'lk_prof_prod', name: '<prod>\u000e', dangerous: true },
];
const project = 'lk_proj_a';
const base: JoinInvite = {
  id: '0f'.repeat(16),
  label: 'Alex',
  state: 'open',
  expires: 1_800_000_000,
  manual: false,
  approved: false,
  last_error: null,
  transcript_hash: null,
  review: null,
};
const ready: JoinInvite = {
  ...base,
  state: 'bound',
  label: '<Alex>\u009f',
  fingerprint: '0123456789abcdef'.repeat(4),
  transcript_hash: hash,
  review: {
    phrase: 'tiger-maple-seven-harbor',
    project: '<script>\u0007',
    team: 'Ops\u202e' + 'z'.repeat(130),
    role: '<developer>\u0000',
    profiles,
  },
};

const mounted: ReturnType<typeof mountComponent>[] = [];
function load(invites: JoinInvite[] = []): JoinInvites {
  return {
    can_invite: true,
    delivery: 'shared_folder',
    project: 'Acme API',
    team: 'Platform',
    profiles,
    invites,
  };
}

function panel() {
  const view = mountComponent(TeamJoinPanel, {
    projectId: project,
    initialProfileId: profiles[0].id,
  });
  mounted.push(view);
  return view;
}

afterEach(() => {
  for (const view of mounted.splice(0)) view.unmount();
  rpc.mockReset();
  vi.useRealTimers();
});

it('requires separate dangerous-profile consent, focuses Cancel, shows project/team, and copies the agent code verbatim', async () => {
  const code = 'lkjoin1_synthetic';
  rpc
    .mockResolvedValueOnce(load())
    .mockResolvedValueOnce({ code, label: '<Agent label>\u0001' })
    .mockResolvedValueOnce(load())
    .mockResolvedValueOnce(null);
  const { root } = panel();
  await settle();
  await click(button(root, 'Invite teammate'));
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  expect(root.focused).toBe(button(dialog, 'Cancel'));
  expect(findNode(dialog, (node) => node.tag === 'form')).toBeUndefined();
  expect(nodeText(dialog)).toContain('Project Acme API');
  expect(nodeText(dialog)).toContain('Team Platform');
  await input(control(root, 'Teammate name'), 'Alex');
  expect(button(root, 'Create invite').props.disabled).toBe(false);

  const dangerous = control(root, '<prod> (dangerous)');
  await check(dangerous);
  const confirm = control(root, 'I confirm sharing the selected dangerous profiles.');
  expect(button(root, 'Create invite').props.disabled).toBe(true);
  (button(root, 'Create invite').props.onClick as () => void)();
  await settle();
  expect(rpc).toHaveBeenCalledTimes(1);
  await check(confirm);
  await check(control(root, 'dev'), false);
  expect(button(root, 'Create invite').props.disabled).toBe(true);
  await check(confirm);
  await click(button(root, 'Create invite'));

  expect(rpc).toHaveBeenCalledWith('desktop_team_join_invite', {
    request: {
      project_id: project,
      label: 'Alex',
      role: 'developer',
      profile_ids: ['lk_prof_prod'],
      expires_in_minutes: 1440,
      confirm_dangerous: true,
      folder: null,
    },
  });
  expect(nodeText(root)).toContain('One-time invite code');
  expect(nodeText(root)).toContain('Send this to <Agent label>');
  expect(nodeText(root)).toContain('locket team join <code>');
  expect(nodeText(root)).toContain(code);
  await click(button(root, 'Copy'));
  expect(rpc).toHaveBeenCalledWith('desktop_copy_text_plain', { text: code });
  expect(nodeText(root)).toContain('Copied');
});

it('renders each pending state and its own sanitized error', async () => {
  const fixtures: Array<[Partial<JoinInvite>, string]> = [
    [base, 'Waiting for request'],
    [ready, 'Phrase ready'],
    [{ ...ready, approved: true }, 'Waiting for teammate'],
    [{ state: 'used' }, 'Finalized'],
    [{ state: 'rejected' }, 'Rejected'],
    [{ state: 'revoked' }, 'Revoked'],
    [{ state: 'expired' }, 'Expired'],
    [{ last_error: 'Unwritable <folder>\u001b' }, 'Error'],
    [{ last_error: 'Signing key unavailable' }, 'Error'],
  ];
  rpc.mockResolvedValue(
    load(
      fixtures.map(([item], index) => ({
        ...base,
        ...item,
        id: String(index),
        label: `Teammate ${index}`,
      })),
    ),
  );
  const { root } = panel();
  await settle();
  for (const [[item, status], index] of fixtures.map((entry, index) => [entry, index] as const)) {
    const row = nodeBy(
      root,
      (node) => node.tag === 'li' && nodeText(node).startsWith(`Teammate ${index}`),
    );
    expect(nodeText(row)).toContain(status);
    if (item.last_error) {
      expect(nodeText(row)).toContain(item.last_error.replace('\u001b', ''));
      expect(nodeText(row)).not.toContain('\u001b');
    }
  }
});

it('focuses Cancel, renders the agent phrase and names as text, and approves only the reviewed transcript', async () => {
  rpc
    .mockResolvedValueOnce(load([ready]))
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce(load([{ ...ready, approved: true }]));
  const { root } = panel();
  await settle();
  const open = button(root, 'Review phrase for <Alex>');
  await click(open);
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  expect(dialog.open).toBe(true);
  const cancel = button(dialog, 'Cancel');
  expect(cancel.props.autofocus).toBeDefined();
  expect(root.focused).toBe(cancel);
  expect(
    findNode(dialog, (node) => node.tag === 'form' || node.props.innerHTML !== undefined),
  ).toBeUndefined();
  expect(nodeText(dialog)).toContain('tiger-maple-seven-harbor');
  expect(nodeText(dialog)).toContain('Project <script>');
  expect(nodeText(dialog)).toContain('Team Ops' + 'z'.repeat(117) + ' Teammate');
  expect(nodeText(dialog)).toContain(
    'Teammate <Alex> Device fingerprint 0123456789ab Role <developer> Profiles dev <prod> (dangerous)',
  );
  expect(nodeText(dialog)).not.toContain(ready.fingerprint!);
  expect(nodeText(dialog)).not.toMatch(/[\p{Cc}\p{Bidi_Control}]/u);
  expect(findNode(dialog, (node) => node.tag === 'script' || node.tag === 'prod')).toBeUndefined();
  expect(
    findNode(dialog, (node) => node.tag === 'button' && nodeText(node) === 'Reject'),
  ).toBeUndefined();
  await click(cancel);
  expect(root.focused).toBe(open);
  expect(rpc).toHaveBeenCalledTimes(1);

  await click(open);
  await click(button(dialog, 'Approve'));
  expect(rpc).toHaveBeenNthCalledWith(2, 'desktop_team_join_approve', {
    request: { project_id: project, invite_id: ready.id, transcript_hash: hash },
  });
  expect(dialog.open).toBe(false);
  expect(nodeText(root)).toContain('Waiting for teammate');
});

it('keeps an approval failure visible and revokes open invites separately', async () => {
  const open = { ...base, id: '12'.repeat(16) };
  rpc
    .mockResolvedValueOnce(load([ready, open]))
    .mockRejectedValueOnce({
      kind: 'rejected',
      code: 'AccessDenied',
      message: 'Transcript rejected',
    })
    .mockResolvedValueOnce({ cancellation: null })
    .mockResolvedValueOnce(load([{ ...open, state: 'revoked' }]));
  const { root } = panel();
  await settle();
  await click(button(root, 'Review phrase for <Alex>'));
  await click(button(root, 'Approve'));
  expect(nodeText(root)).toContain('Transcript rejected');
  await click(button(root, 'Cancel'));
  await click(button(root, 'Revoke invite for Alex'));
  await click(
    button(
      nodeBy(root, (node) => node.tag === 'dialog'),
      'Revoke',
    ),
  );
  expect(rpc).toHaveBeenCalledWith('desktop_team_join_cancel', {
    request: { project_id: project, invite_id: open.id, action: 'revoke' },
  });
  expect(nodeText(root)).toContain('Revoked');
});

it('discards an invite code that arrives after switching projects', async () => {
  const issued = deferred<unknown>();
  rpc
    .mockResolvedValueOnce(load())
    .mockReturnValueOnce(issued.promise)
    .mockResolvedValueOnce(load());
  const view = panel();
  await settle();
  await click(button(view.root, 'Invite teammate'));
  await input(control(view.root, 'Teammate name'), 'Alex');
  await click(button(view.root, 'Create invite'));
  view.setProps({ projectId: 'lk_proj_b' });
  await settle();
  issued.resolve({ code: 'lkjoin1_obsolete', label: 'Alex' });
  await settle();
  expect(nodeText(view.root)).not.toContain('lkjoin1_obsolete');
});

it('creates a manual invite on a remote backend and shows the CLI continuation', async () => {
  rpc
    .mockResolvedValueOnce({ ...load(), delivery: 'manual' })
    .mockResolvedValueOnce({
      code: 'lkjoin1_manual_fixture',
      label: 'Alex',
      id: base.id,
      manual: true,
    })
    .mockResolvedValueOnce({ ...load(), delivery: 'manual' });
  const { root } = panel();
  await settle();
  await click(button(root, 'Invite teammate'));
  await input(control(root, 'Teammate name'), 'Alex');
  await click(button(root, 'Create invite'));
  expect(nodeText(root)).toContain(`locket team pending ${base.id}`);
  expect(rpc).toHaveBeenNthCalledWith(2, 'desktop_team_join_invite', {
    request: {
      project_id: project,
      label: 'Alex',
      role: 'developer',
      profile_ids: [profiles[0].id],
      expires_in_minutes: 1440,
      confirm_dangerous: false,
      folder: null,
    },
  });
});

it('rejects a pending manual join from the list and offers its signed cancellation', async () => {
  const cancellation = 'lkjoinmsg1_fixture';
  rpc
    .mockResolvedValueOnce(load([{ ...ready, manual: true }]))
    .mockResolvedValueOnce({ cancellation })
    .mockResolvedValueOnce(load([{ ...ready, state: 'rejected' }]));
  const { root } = panel();
  await settle();
  await click(button(root, 'Reject join for <Alex>'));
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  await click(button(dialog, 'Reject'));
  expect(rpc).toHaveBeenNthCalledWith(2, 'desktop_team_join_cancel', {
    request: { project_id: project, invite_id: ready.id, action: 'reject' },
  });
  expect(nodeText(dialog)).toContain('Send this signed cancellation to your teammate.');
  expect(nodeText(dialog)).toContain(cancellation);
});

it('offers delivery retry for an approved invite and preserves review access for a bound invite with an error', async () => {
  rpc.mockResolvedValue(
    load([
      { ...ready, id: '1', label: 'ReadyWithErr', last_error: 'Shared folder temporarily offline' },
      {
        ...base,
        id: '2',
        label: 'DoneWithErr',
        state: 'used',
        last_error: 'Shared folder could not be written.\u001b',
      },
      { ...base, id: '3', label: 'RevokedWithErr', state: 'revoked', last_error: 'Stale error' },
    ]),
  );
  const { root } = panel();
  await settle();
  const readyRow = nodeBy(
    root,
    (node) => node.tag === 'li' && nodeText(node).startsWith('ReadyWithErr'),
  );
  expect(nodeText(readyRow)).toContain('Phrase ready');
  expect(nodeText(readyRow)).toContain('Shared folder temporarily offline');
  expect(button(readyRow, 'Review phrase for ReadyWithErr')).toBeDefined();

  const doneRow = nodeBy(
    root,
    (node) => node.tag === 'li' && nodeText(node).startsWith('DoneWithErr'),
  );
  expect(nodeText(doneRow)).toContain('Approved — delivery pending');
  expect(nodeText(doneRow)).toContain('Shared folder could not be written.');
  expect(nodeText(doneRow)).not.toContain('\u001b');
  expect(nodeText(doneRow)).not.toContain('Review phrase');
  expect(nodeText(root)).toContain('RevokedWithErr Revoked');
  rpc.mockResolvedValueOnce(load([{ ...base, id: '2', label: 'DoneWithErr', state: 'used' }]));
  await click(button(doneRow, 'Retry delivery for DoneWithErr'));
  expect(rpc).toHaveBeenNthCalledWith(2, 'desktop_team_join_list', {
    request: { project_id: project },
  });
  expect(rpc).toHaveBeenCalledTimes(2);
  expect(nodeText(doneRow)).toContain('Finalized');
  expect(nodeText(doneRow)).not.toContain('Retry delivery');
});

it('shows a partial approval immediately while the list is refreshing', async () => {
  const listed = deferred<JoinInvites>();
  rpc
    .mockResolvedValueOnce(load([ready]))
    .mockResolvedValueOnce({
      approved: true,
      delivered: false,
      delivery_error: 'Could not write to the shared folder.\u001b',
    })
    .mockReturnValueOnce(listed.promise);
  const { root } = panel();
  await settle();
  await click(button(root, 'Review phrase for <Alex>'));
  await click(button(root, 'Approve'));
  expect(nodeText(root)).toContain('Approved — delivery pending');
  expect(nodeText(root)).toContain('Could not write to the shared folder.');
  expect(nodeText(root)).not.toContain('\u001b');
  expect(
    findNode(root, (node) => node.props['aria-label'] === 'Review phrase for <Alex>'),
  ).toBeUndefined();
  expect(button(root, 'Retry delivery for <Alex>')).toBeDefined();

  listed.resolve(load([{ ...ready, state: 'used', approved: true }]));
  await settle();
  expect(nodeText(root)).toContain('Finalized');
  expect(nodeText(root)).not.toContain('Approved — delivery pending');
});

it('closes an open review or revoke dialog when polling sees the invite changed or vanished', async () => {
  const changedHash = Array.from({ length: 32 }, (_, index) => 255 - index);
  rpc
    .mockResolvedValueOnce(load([ready]))
    .mockResolvedValueOnce(load([{ ...ready, transcript_hash: changedHash }]));
  const { root } = panel();
  await settle();
  await click(button(root, 'Review phrase for <Alex>'));
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  expect(dialog.open).toBe(true);
  await click(button(root, 'Refresh pending joins'));
  expect(dialog.open).toBe(false);
});

it('preserves focus on Approve across polls with the same review transcript', async () => {
  vi.useFakeTimers();
  rpc
    .mockResolvedValueOnce(load([ready]))
    .mockResolvedValueOnce(load([structuredClone(ready)]))
    .mockResolvedValueOnce(load([{ ...structuredClone(ready), label: 'Updated teammate' }]));
  const { root } = panel();
  await settle();
  await click(button(root, 'Review phrase for <Alex>'));
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  const approve = button(dialog, 'Approve');
  approve.focus();

  await vi.advanceTimersByTimeAsync(3000);
  expect(rpc).toHaveBeenCalledTimes(2);
  expect(dialog.open).toBe(true);
  expect(root.focused).toBe(approve);

  await vi.advanceTimersByTimeAsync(3000);
  expect(nodeText(dialog)).toContain('Updated teammate');
  expect(root.focused).toBe(approve);
});

it('closes an idle invite dialog and shows the error when a poll fails', async () => {
  vi.useFakeTimers();
  rpc.mockResolvedValueOnce(load()).mockRejectedValueOnce({
    kind: 'rejected',
    code: 'UnlockRequired',
    message: 'Locked',
  });
  const { root } = panel();
  await settle();
  await click(button(root, 'Invite teammate'));
  const dialog = nodeBy(root, (node) => node.tag === 'dialog');
  expect(dialog.open).toBe(true);

  await vi.advanceTimersByTimeAsync(3000);
  expect(dialog.open).toBe(false);
  expect(nodeText(root)).toContain('Unlock this project to view and manage pending joins.');
});
