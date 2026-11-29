export interface JoinProfile {
  id: string;
  name: string;
  dangerous: boolean;
}

export interface JoinReview {
  phrase: string;
  project: string;
  team: string;
  role: string;
  profiles: JoinProfile[];
}

export interface JoinInvite {
  id: string;
  label: string;
  state: string;
  expires: number;
  manual: boolean;
  approved: boolean;
  transcript_hash: number[] | null;
  review: JoinReview | null;
  last_error: string | null;
}

export interface JoinInvites {
  can_invite: boolean;
  delivery: 'choose_folder' | 'shared_folder' | 'manual';
  profiles: JoinProfile[];
  invites: JoinInvite[];
}

export interface CreateJoinInvite {
  project_id: string;
  label: string;
  role: string;
  profile_ids: string[];
  expires_in_minutes: number;
  confirm_dangerous: boolean;
  folder: string | null;
}

export interface CreatedJoinInvite {
  code: string;
  label: string;
  id: string;
  manual: boolean;
}

export function joinInviteStatus(invite: JoinInvite): string {
  if (invite.last_error) return 'Error';
  switch (invite.state) {
    case 'open':
      return 'Waiting for request';
    case 'bound':
      if (invite.approved) return 'Waiting for teammate';
      return invite.review && invite.transcript_hash ? 'Phrase ready' : 'Waiting for phrase';
    case 'used':
      return 'Finalized';
    case 'rejected':
      return 'Rejected';
    case 'revoked':
      return 'Revoked';
    case 'expired':
      return 'Expired';
    default:
      return 'Unknown state';
  }
}

export function joinDisplayText(value: string, maxLength = 120): string {
  return Array.from(value.replace(/[\p{Cc}\p{Bidi_Control}]/gu, ''))
    .slice(0, maxLength)
    .join('');
}
