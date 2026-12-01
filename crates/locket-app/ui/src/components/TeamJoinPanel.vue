<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, useTemplateRef, watch } from 'vue';
import {
  actionError,
  desktopCopyTextPlain,
  desktopPickDirectory,
  desktopTeamJoinApprove,
  desktopTeamJoinCancel,
  desktopTeamJoinInvite,
  desktopTeamJoinList,
  type AgentResult,
} from '../agent/client';
import type { AgentClientError } from '../agent/types';
import {
  joinDeliveryPending,
  joinDisplayText,
  joinInviteStatus,
  type ApprovedJoin,
  type CreatedJoinInvite,
  type JoinInvite,
  type JoinInvites,
  type JoinReview,
} from '../team/join';
import { formatTime } from '../utils/formatTime';
import { createRequestLifetime } from '../utils/requestLifetime';

const props = defineProps<{
  projectId: string;
  initialProfileId?: string;
}>();

type DialogState =
  | { kind: 'invite' }
  | { kind: 'code'; invite: CreatedJoinInvite }
  | { kind: 'review'; invite: JoinInvite }
  | { kind: 'reject' | 'revoke'; invite: JoinInvite }
  | { kind: 'cancellation'; block: string };

const data = ref<JoinInvites | null>(null);
const loading = ref(false);
const loadError = ref('');
const dialog = ref<DialogState | null>(null);
const modal = useTemplateRef<HTMLDialogElement>('modal');
const cancelControl = useTemplateRef<HTMLButtonElement>('cancel');
const heading = useTemplateRef<HTMLElement>('heading');
const returnFocus = ref<HTMLElement | null>(null);
const error = ref('');
const busy = ref(false);
const copied = ref(false);
const name = ref('');
const role = ref('developer');
const folder = ref('');
const manual = ref(false);
const selectedProfiles = ref<string[]>([]);
const expires = ref<number | string>(1440);
const confirmDangerous = ref(false);
const reads = createRequestLifetime();
const writes = createRequestLifetime();

const profiles = computed(() => data.value?.profiles ?? []);
const needsDangerousConsent = computed(() =>
  profiles.value.some(
    (profile) => profile.dangerous && selectedProfiles.value.includes(profile.id),
  ),
);
const canChooseFolder = computed(() => data.value?.delivery === 'choose_folder');
const needsFolder = computed(() => canChooseFolder.value && !manual.value);
const nameEncoder = new TextEncoder();
const safeName = computed(() => joinDisplayText(name.value).trim());
const canCreate = computed(
  () =>
    data.value?.can_invite &&
    !!safeName.value &&
    nameEncoder.encode(safeName.value).length <= 80 &&
    selectedProfiles.value.length > 0 &&
    selectedProfiles.value.every((id) => profiles.value.some((profile) => profile.id === id)) &&
    typeof expires.value === 'number' &&
    Number.isInteger(expires.value) &&
    expires.value >= 5 &&
    expires.value <= 43200 &&
    (!needsFolder.value || !!folder.value.trim()) &&
    (!needsDangerousConsent.value || confirmDangerous.value),
);

watch(selectedProfiles, () => (confirmDangerous.value = false), { flush: 'sync' });

function displayError(failure: AgentClientError): string {
  if (failure.kind === 'rejected' && failure.code === 'UnlockRequired') {
    return 'Unlock this project to view and manage pending joins.';
  }
  return joinDisplayText(
    failure.kind === 'rejected' && failure.code === 'TeamJoinRejected'
      ? failure.message
      : actionError(failure),
    480,
  );
}

function formatExpiry(seconds: number): string {
  const date = new Date(seconds * 1000);
  return Number.isFinite(date.getTime()) ? formatTime(date.toISOString(), 'datetime') : 'Unknown';
}

function sameBytes(a: number[] | null, b: number[] | null): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  return a.every((byte, index) => byte === b[index]);
}

function sameReview(a: JoinReview | null, b: JoinReview | null): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.phrase === b.phrase &&
    a.project === b.project &&
    a.team === b.team &&
    a.role === b.role &&
    a.profiles.length === b.profiles.length &&
    a.profiles.every((profile, index) => {
      const other = b.profiles[index];
      return (
        profile.id === other.id &&
        profile.name === other.name &&
        profile.dangerous === other.dangerous
      );
    })
  );
}

function reconcileDialog(invites: JoinInvite[]): void {
  const current = dialog.value;
  if (busy.value || !current) return;
  if (current.kind !== 'review' && current.kind !== 'reject' && current.kind !== 'revoke') return;
  const { kind, invite } = current;
  const latest = invites.find((item) => item.id === invite.id);
  if (
    !latest ||
    latest.state !== (kind === 'revoke' ? 'open' : 'bound') ||
    (kind === 'review' &&
      (latest.approved ||
        !latest.review ||
        !latest.transcript_hash ||
        !sameBytes(latest.transcript_hash, invite.transcript_hash)))
  ) {
    dialog.value = null;
    return;
  }
  if (
    latest.state !== invite.state ||
    latest.label !== invite.label ||
    latest.expires !== invite.expires ||
    latest.manual !== invite.manual ||
    latest.approved !== invite.approved ||
    latest.fingerprint !== invite.fingerprint ||
    latest.last_error !== invite.last_error ||
    !sameReview(latest.review, invite.review) ||
    !sameBytes(latest.transcript_hash, invite.transcript_hash)
  ) {
    dialog.value = { kind, invite: latest };
  }
}

async function refresh(force = false) {
  if (loading.value && !force) return;
  const current = reads.begin();
  loading.value = true;
  const result = await desktopTeamJoinList({ project_id: props.projectId });
  if (!current()) return;
  loading.value = false;
  if (result.ok) {
    data.value = result.value;
    loadError.value = '';
    reconcileDialog(result.value.invites);
  } else {
    data.value = null;
    loadError.value = displayError(result.error);
    if (
      !busy.value &&
      (dialog.value?.kind === 'invite' ||
        dialog.value?.kind === 'review' ||
        dialog.value?.kind === 'reject' ||
        dialog.value?.kind === 'revoke')
    ) {
      dialog.value = null;
    }
  }
}

watch(
  () => props.projectId,
  () => {
    reads.invalidate();
    writes.invalidate();
    data.value = null;
    dialog.value = null;
    loading.value = false;
    busy.value = false;
    loadError.value = '';
    void refresh();
  },
  { immediate: true, flush: 'sync' },
);

let interval: ReturnType<typeof setInterval>;
onMounted(() => {
  interval = setInterval(() => void refresh(), 3000);
});
onUnmounted(() => {
  clearInterval(interval);
  reads.dispose();
  writes.dispose();
});

const dialogIdentity = computed(() => {
  const current = dialog.value;
  if (!current) return null;
  const { kind } = current;
  return kind === 'review' || kind === 'reject' || kind === 'revoke'
    ? `${kind}:${current.invite.id}`
    : kind;
});

watch(dialogIdentity, async (next) => {
  await nextTick();
  if (next !== dialogIdentity.value || !modal.value) return;
  if (next) {
    if (!modal.value.open) modal.value.showModal();
    cancelControl.value?.focus();
  } else {
    modal.value.close();
    if (returnFocus.value?.isConnected) returnFocus.value.focus();
    else heading.value?.focus();
    returnFocus.value = null;
  }
});

function open(event: MouseEvent, next: DialogState) {
  returnFocus.value = event.currentTarget as HTMLElement;
  error.value = '';
  copied.value = false;
  dialog.value = next;
}

function openInvite(event: MouseEvent) {
  name.value = '';
  role.value = 'developer';
  folder.value = '';
  manual.value = false;
  expires.value = 1440;
  const initialId = props.initialProfileId;
  selectedProfiles.value =
    initialId && profiles.value.some((profile) => profile.id === initialId) ? [initialId] : [];
  open(event, { kind: 'invite' });
}

function close() {
  if (!busy.value) dialog.value = null;
}

async function perform<T>(request: () => Promise<AgentResult<T>>, complete: (value: T) => void) {
  if (busy.value) return;
  const current = writes.begin();
  busy.value = true;
  error.value = '';
  const result = await request();
  if (!current()) return;
  busy.value = false;
  if (result.ok) complete(result.value);
  else error.value = displayError(result.error);
}

function createInvite() {
  if (!canCreate.value || typeof expires.value !== 'number') return;
  const request = {
    project_id: props.projectId,
    label: safeName.value,
    role: role.value,
    profile_ids: [...selectedProfiles.value],
    expires_in_minutes: expires.value,
    confirm_dangerous: confirmDangerous.value,
    folder: needsFolder.value ? folder.value.trim() : null,
  };
  void perform(
    () => desktopTeamJoinInvite(request),
    (invite) => {
      dialog.value = { kind: 'code', invite };
      void refresh(true);
    },
  );
}

function chooseFolder() {
  void perform(
    () => desktopPickDirectory('Choose the team shared folder'),
    (path) => {
      if (path) folder.value = path;
    },
  );
}

function copy(text: string) {
  void perform(
    () => desktopCopyTextPlain(text),
    () => (copied.value = true),
  );
}

function approve() {
  const current = dialog.value;
  if (current?.kind !== 'review' || !current.invite.transcript_hash) return;
  const request = {
    project_id: props.projectId,
    invite_id: current.invite.id,
    transcript_hash: [...current.invite.transcript_hash],
  };
  void perform<ApprovedJoin | void>(
    () => desktopTeamJoinApprove(request),
    (result) => {
      if (result?.delivered === false && data.value) {
        const pending: JoinInvite = {
          ...current.invite,
          state: 'used',
          approved: true,
          last_error:
            result.delivery_error?.trim() ||
            'Could not deliver the first package to the shared folder.',
        };
        data.value.invites = data.value.invites.map((invite) =>
          invite.id === request.invite_id ? pending : invite,
        );
      }
      dialog.value = null;
      void refresh(true);
    },
  );
}

function cancelInvite() {
  const current = dialog.value;
  if (current?.kind !== 'reject' && current?.kind !== 'revoke') return;
  const request = {
    project_id: props.projectId,
    invite_id: current.invite.id,
    action: current.kind,
  };
  void perform(
    () => desktopTeamJoinCancel(request),
    ({ cancellation }) => {
      dialog.value = cancellation ? { kind: 'cancellation', block: cancellation } : null;
      void refresh(true);
    },
  );
}
</script>

<template>
  <section class="join-panel" aria-labelledby="pending-joins-heading">
    <header class="join-panel__header">
      <h3 id="pending-joins-heading" ref="heading" tabindex="-1">Pending joins</h3>
      <div class="join-panel__actions">
        <button type="button" class="companion-button" :disabled="loading" @click="refresh()">
          Refresh pending joins
        </button>
        <button
          v-if="data?.can_invite"
          type="button"
          class="companion-button companion-button--primary"
          @click="openInvite"
        >
          Invite teammate
        </button>
      </div>
    </header>
    <p v-if="loadError" role="status">{{ loadError }}</p>
    <p v-else-if="!data">Loading pending joins…</p>
    <p v-if="data?.can_invite && data.delivery === 'manual'">
      This backend uses a manual exchange. You can create the invite here and continue in the CLI.
    </p>
    <p v-if="data && data.invites.length === 0">No team invites yet.</p>
    <ul v-if="data?.invites.length" class="join-panel__list">
      <li v-for="invite in data.invites" :key="invite.id" class="join-panel__row">
        <div>
          <strong>{{ joinDisplayText(invite.label) }}</strong>
          <p>{{ joinInviteStatus(invite) }}</p>
          <p v-if="invite.last_error" class="join-panel__error">
            {{ joinDisplayText(invite.last_error, 480) }}
          </p>
          <p v-if="invite.state === 'open' || invite.state === 'bound'">
            Expires {{ formatExpiry(invite.expires) }}
          </p>
          <p v-if="invite.manual && (invite.state === 'open' || invite.state === 'bound')">
            Resume the manual exchange with
            <code>locket team pending {{ joinDisplayText(invite.id) }}</code
            >.
          </p>
        </div>
        <div class="join-panel__actions">
          <button
            v-if="joinDeliveryPending(invite)"
            type="button"
            class="companion-button"
            :aria-label="`Retry delivery for ${joinDisplayText(invite.label)}`"
            :disabled="loading || busy"
            @click="refresh()"
          >
            Retry delivery
          </button>
          <button
            v-if="
              invite.state === 'bound' &&
              !invite.approved &&
              invite.review &&
              invite.transcript_hash
            "
            type="button"
            class="companion-button"
            :aria-label="`Review phrase for ${joinDisplayText(invite.label)}`"
            @click="open($event, { kind: 'review', invite })"
          >
            Review phrase
          </button>
          <button
            v-if="data.can_invite && invite.state === 'bound'"
            type="button"
            class="companion-button"
            :aria-label="`Reject join for ${joinDisplayText(invite.label)}`"
            @click="open($event, { kind: 'reject', invite })"
          >
            Reject
          </button>
          <button
            v-if="data.can_invite && invite.state === 'open'"
            type="button"
            class="companion-button"
            :aria-label="`Revoke invite for ${joinDisplayText(invite.label)}`"
            @click="open($event, { kind: 'revoke', invite })"
          >
            Revoke
          </button>
        </div>
      </li>
    </ul>

    <dialog
      ref="modal"
      class="join-dialog"
      aria-labelledby="team-join-dialog-title"
      @cancel.prevent="close"
    >
      <template v-if="dialog?.kind === 'invite'">
        <h3 id="team-join-dialog-title">Invite teammate</h3>
        <dl v-if="data?.project || data?.team" class="join-dialog__details">
          <template v-if="data.project">
            <dt>Project</dt>
            <dd>{{ joinDisplayText(data.project) }}</dd>
          </template>
          <template v-if="data.team">
            <dt>Team</dt>
            <dd>{{ joinDisplayText(data.team) }}</dd>
          </template>
        </dl>
        <div class="join-dialog__form">
          <label>
            Teammate name
            <input v-model="name" maxlength="80" required />
          </label>
          <label>
            Role
            <select v-model="role">
              <option value="developer">Developer</option>
              <option value="maintainer">Maintainer</option>
              <option value="read-only">Read-only</option>
            </select>
          </label>
          <fieldset>
            <legend>Profiles</legend>
            <label v-for="profile in profiles" :key="profile.id" class="join-dialog__check">
              <input v-model="selectedProfiles" :value="profile.id" type="checkbox" />
              <span>
                {{ joinDisplayText(profile.name) }}
                <strong v-if="profile.dangerous" class="join-panel__warning"> (dangerous)</strong>
              </span>
            </label>
          </fieldset>
          <label v-if="needsDangerousConsent" class="join-dialog__check">
            <input v-model="confirmDangerous" type="checkbox" />
            <span>I confirm sharing the selected dangerous profiles.</span>
          </label>
          <label>
            Expiry (minutes)
            <input v-model.number="expires" type="number" min="5" max="43200" required />
          </label>
          <label v-if="canChooseFolder" class="join-dialog__check">
            <input v-model="manual" type="checkbox" />
            <span>Exchange pairing messages manually.</span>
          </label>
          <template v-if="needsFolder">
            <label>
              Shared folder
              <input v-model="folder" required />
            </label>
            <button type="button" class="companion-button" :disabled="busy" @click="chooseFolder">
              Choose shared folder
            </button>
            <p>Choose an existing writable folder you and your teammate can both access.</p>
          </template>
          <p v-if="error" class="join-panel__error" role="alert">{{ error }}</p>
          <div class="join-panel__actions join-dialog__actions">
            <button
              ref="cancel"
              type="button"
              class="companion-button companion-button--primary"
              :disabled="busy"
              autofocus
              @click="close"
            >
              Cancel
            </button>
            <button
              type="button"
              class="companion-button"
              :disabled="busy || !canCreate"
              @click="createInvite"
            >
              {{ busy ? 'Creating…' : 'Create invite' }}
            </button>
          </div>
        </div>
      </template>
      <template v-else-if="dialog?.kind === 'code' || dialog?.kind === 'cancellation'">
        <h3 id="team-join-dialog-title">
          {{ dialog.kind === 'code' ? 'One-time invite code' : 'Signed cancellation' }}
        </h3>
        <p v-if="dialog.kind === 'code'">
          Send this to {{ joinDisplayText(dialog.invite.label) }}. They run
          <code>locket team join &lt;code&gt;</code> in the project folder.
        </p>
        <p v-else>Send this signed cancellation to your teammate.</p>
        <p v-if="dialog.kind === 'code' && dialog.invite.manual">
          Continue the manual exchange with
          <code>locket team pending {{ joinDisplayText(dialog.invite.id) }}</code
          >.
        </p>
        <code class="join-dialog__code">
          {{ dialog.kind === 'code' ? dialog.invite.code : dialog.block }}
        </code>
        <p v-if="error" class="join-panel__error" role="alert">{{ error }}</p>
        <div class="join-panel__actions join-dialog__actions">
          <button
            ref="cancel"
            type="button"
            class="companion-button"
            :disabled="busy"
            autofocus
            @click="close"
          >
            Done
          </button>
          <button
            type="button"
            class="companion-button companion-button--primary"
            :disabled="busy"
            @click="copy(dialog.kind === 'code' ? dialog.invite.code : dialog.block)"
          >
            Copy
          </button>
          <span v-if="copied" role="status">Copied</span>
        </div>
      </template>
      <template v-else-if="dialog?.kind === 'review' && dialog.invite.review">
        <h3 id="team-join-dialog-title">Review join phrase</h3>
        <p class="join-dialog__phrase">{{ joinDisplayText(dialog.invite.review.phrase) }}</p>
        <p>Read the phrase to your teammate on a call. Approve only if they see the same words.</p>
        <dl class="join-dialog__details">
          <dt>Project</dt>
          <dd>{{ joinDisplayText(dialog.invite.review.project) }}</dd>
          <dt>Team</dt>
          <dd>{{ joinDisplayText(dialog.invite.review.team) }}</dd>
          <dt>Teammate</dt>
          <dd>{{ joinDisplayText(dialog.invite.label) }}</dd>
          <template v-if="dialog.invite.fingerprint">
            <dt>Device fingerprint</dt>
            <dd>
              <code>{{ joinDisplayText(dialog.invite.fingerprint, 12) }}</code>
            </dd>
          </template>
          <dt>Role</dt>
          <dd>{{ joinDisplayText(dialog.invite.review.role) }}</dd>
          <dt>Profiles</dt>
          <dd>
            <ul>
              <li v-for="profile in dialog.invite.review.profiles" :key="profile.id">
                {{ joinDisplayText(profile.name) }}
                <strong v-if="profile.dangerous" class="join-panel__warning"> (dangerous)</strong>
              </li>
            </ul>
          </dd>
        </dl>
        <p v-if="error" class="join-panel__error" role="alert">{{ error }}</p>
        <div class="join-panel__actions join-dialog__actions">
          <button
            ref="cancel"
            type="button"
            class="companion-button companion-button--primary"
            :disabled="busy"
            autofocus
            @click="close"
          >
            Cancel
          </button>
          <button type="button" class="companion-button" :disabled="busy" @click="approve">
            {{ busy ? 'Verifying…' : 'Approve' }}
          </button>
        </div>
      </template>
      <template v-else-if="dialog?.kind === 'reject' || dialog?.kind === 'revoke'">
        <h3 id="team-join-dialog-title">
          {{ dialog.kind === 'reject' ? 'Reject join' : 'Revoke invite' }}
        </h3>
        <p>{{ joinDisplayText(dialog.invite.label) }} will need a new invite to join.</p>
        <p v-if="error" class="join-panel__error" role="alert">{{ error }}</p>
        <div class="join-panel__actions join-dialog__actions">
          <button
            ref="cancel"
            type="button"
            class="companion-button companion-button--primary"
            :disabled="busy"
            autofocus
            @click="close"
          >
            Cancel
          </button>
          <button type="button" class="companion-button" :disabled="busy" @click="cancelInvite">
            {{ dialog.kind === 'reject' ? 'Reject' : 'Revoke' }}
          </button>
        </div>
      </template>
    </dialog>
  </section>
</template>

<style scoped>
.join-panel {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 1rem;
}

.join-panel :where(h3, p),
.join-dialog :where(h3, p, ul, dd) {
  margin: 0;
}

.join-panel__header,
.join-panel__row {
  display: flex;
  flex-wrap: wrap;
  align-items: start;
  justify-content: space-between;
  gap: 0.75rem;
}

.join-panel__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.5rem;
}

.join-panel__list {
  list-style: none;
  padding: 0;
  margin: 0.75rem 0 0;
}

.join-panel__row {
  padding: 0.7rem 0;
  border-top: 1px solid var(--border-subtle);
  overflow-wrap: anywhere;
}

.join-panel__warning {
  color: var(--warn);
}

.join-panel__error {
  color: var(--danger);
}

.join-dialog {
  width: min(34rem, calc(100% - 2rem));
  max-height: calc(100% - 2rem);
  box-sizing: border-box;
  padding: 1.25rem;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-lg);
  background: var(--bg-surface);
  color: var(--text-primary);
  box-shadow: var(--shadow-lg);
  overflow-wrap: anywhere;
}

.join-dialog::backdrop {
  background: var(--backdrop);
}

.join-dialog > * + * {
  margin-top: 0.75rem;
}

.join-dialog__form,
.join-dialog__form > label:not(.join-dialog__check) {
  display: grid;
  gap: 0.65rem;
}

.join-dialog__form :where(input:not([type='checkbox']), select, fieldset) {
  box-sizing: border-box;
  min-width: 0;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--bg-elevated);
  color: var(--text-primary);
  padding: 0.5rem;
}

.join-dialog__check {
  display: flex;
  align-items: baseline;
  gap: 0.45rem;
}

.join-dialog__actions {
  justify-content: end;
}

.join-dialog__phrase {
  font-family: var(--font-mono);
  font-size: 1.65rem;
  font-weight: 650;
}

.join-dialog__details {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  column-gap: 0.85rem;
  row-gap: 0.25rem;
}

.join-dialog__details ul {
  padding-left: 1.2rem;
}

.join-dialog__code {
  display: block;
  max-height: 11rem;
  overflow: auto;
  padding: 0.75rem;
  border-radius: var(--radius-sm);
  background: var(--bg-elevated);
  user-select: all;
}
</style>
