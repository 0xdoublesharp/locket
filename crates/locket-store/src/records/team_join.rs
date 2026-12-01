//! Durable pairing exchanges. Protocol and cryptographic checks live in the agent.
#![allow(missing_docs, clippy::missing_errors_doc)]

use rusqlite::{OptionalExtension, Row, params};

use crate::{Store, StoreError};

#[derive(Clone)]
pub struct JoinInviteRecord {
    pub id: [u8; 16],
    pub code: String,
    pub label: String,
    pub device_key_root: String,
    pub manual: bool,
    pub expires: i64,
    pub status: String,
    pub owner_nonce: Option<Vec<u8>>,
    pub request: Option<Vec<u8>>,
    pub sealed_names: Option<Vec<u8>>,
    pub approval: Option<[u8; 32]>,
    pub confirmation: Option<Vec<u8>>,
    pub cancellation: Option<Vec<u8>>,
    pub last_error: Option<String>,
}

pub struct JoinAttemptRecord {
    pub id: [u8; 16],
    pub status: String,
    pub code: Option<String>,
    pub nonce: Option<[u8; 32]>,
    pub device_json: Option<String>,
    pub folder: Option<String>,
    pub peer: Option<Vec<u8>>,
    pub decision: Option<Vec<u8>>,
}

const INVITE_FIELDS: &str = "invite_id,code,label,device_key_root,manual,expires,status,owner_nonce,request,sealed_names,approval,confirmation,cancellation,last_error";

fn invite_row(row: &Row<'_>) -> rusqlite::Result<JoinInviteRecord> {
    Ok(JoinInviteRecord {
        id: row.get(0)?,
        code: row.get(1)?,
        label: row.get(2)?,
        device_key_root: row.get(3)?,
        manual: row.get(4)?,
        expires: row.get(5)?,
        status: row.get(6)?,
        owner_nonce: row.get(7)?,
        request: row.get(8)?,
        sealed_names: row.get(9)?,
        approval: row.get(10)?,
        confirmation: row.get(11)?,
        cancellation: row.get(12)?,
        last_error: row.get(13)?,
    })
}

impl Store {
    pub fn insert_join_invite(
        &self,
        project: &str,
        row: &JoinInviteRecord,
    ) -> Result<(), StoreError> {
        self.connection().execute(
            "INSERT INTO team_join_invites(project_id,invite_id,code,label,device_key_root,manual,expires,status,owner_nonce)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'open',?8)",
            params![project,row.id,row.code,row.label,row.device_key_root,row.manual,row.expires,row.owner_nonce],
        )?;
        Ok(())
    }

    pub fn join_invite(
        &self,
        project: &str,
        id: &[u8; 16],
    ) -> Result<Option<JoinInviteRecord>, StoreError> {
        Ok(self.connection().query_row(
            &format!("SELECT {INVITE_FIELDS} FROM team_join_invites WHERE project_id=?1 AND invite_id=?2"),
            params![project,id],invite_row,
        ).optional()?)
    }

    pub fn join_invites(&self, project: &str) -> Result<Vec<JoinInviteRecord>, StoreError> {
        Ok(self.connection().prepare(&format!(
            "SELECT {INVITE_FIELDS} FROM team_join_invites WHERE project_id=?1 ORDER BY expires,invite_id"
        ))?.query_map([project],invite_row)?.collect::<Result<_,_>>()?)
    }

    pub fn bind_join_invite(
        &self,
        project: &str,
        id: &[u8; 16],
        now: i64,
        request: &[u8],
        names: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(self.connection().execute(
            "UPDATE team_join_invites SET status='bound',request=?4,sealed_names=?5
             WHERE project_id=?1 AND invite_id=?2 AND status='open' AND expires>=?3",
            params![project, id, now, request, names],
        )? == 1)
    }

    pub fn set_join_invite_error(
        &self,
        project: &str,
        id: &[u8; 16],
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        self.connection().execute(
            "UPDATE team_join_invites SET last_error=?3
             WHERE project_id=?1 AND invite_id=?2 AND last_error IS NOT ?3",
            params![project, id, error],
        )?;
        Ok(())
    }

    pub fn close_join_invite(
        &self,
        project: &str,
        id: &[u8; 16],
        status: &str,
        cancellation: Option<&[u8]>,
    ) -> Result<bool, StoreError> {
        Ok(self.connection().execute(
            "UPDATE team_join_invites SET status=?3,owner_nonce=NULL,request=NULL,sealed_names=NULL,
                approval=NULL,confirmation=NULL,cancellation=?4,last_error=NULL
             WHERE project_id=?1 AND invite_id=?2 AND status IN ('open','bound')",
            params![project,id,status,cancellation],
        )? == 1)
    }

    pub fn expire_join_invites(&self, project: &str, now: i64) -> Result<(), StoreError> {
        self.connection().execute(
            "UPDATE team_join_invites SET status='expired',owner_nonce=NULL,request=NULL,
                sealed_names=NULL,approval=NULL,confirmation=NULL,last_error=NULL
             WHERE project_id=?1 AND expires<?2 AND status IN ('open','bound')",
            params![project, now],
        )?;
        Ok(())
    }

    pub fn open_join_attempt(
        &self,
        project: &str,
    ) -> Result<Option<JoinAttemptRecord>, StoreError> {
        if !self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='team_join_attempts')",
            [], |row| row.get::<_, bool>(0),
        )? {
            return Ok(None);
        }
        Ok(self.connection().query_row(
            "SELECT invite_id,status,code,nonce,device_json,folder,peer,decision FROM team_join_attempts
             WHERE project_id=?1 AND status IN ('requested','approved')",
            [project], |row| Ok(JoinAttemptRecord {
                id: row.get(0)?, status: row.get(1)?, code: row.get(2)?, nonce: row.get(3)?,
                device_json: row.get(4)?, folder: row.get(5)?, peer: row.get(6)?, decision: row.get(7)?,
            }),
        ).optional()?)
    }

    pub fn join_attempt_status(
        &self,
        project: &str,
        id: &[u8; 16],
    ) -> Result<Option<String>, StoreError> {
        if !self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='team_join_attempts')",
            [], |row| row.get::<_, bool>(0),
        )? {
            return Ok(None);
        }
        Ok(self
            .connection()
            .query_row(
                "SELECT status FROM team_join_attempts WHERE project_id=?1 AND invite_id=?2",
                params![project, id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn insert_join_attempt(
        &self,
        project: &str,
        row: &JoinAttemptRecord,
    ) -> Result<(), StoreError> {
        self.connection().execute(
            "INSERT INTO team_join_attempts(project_id,invite_id,status,code,nonce,device_json,folder)
             VALUES (?1,?2,'requested',?3,?4,?5,?6)",
            params![project,row.id,row.code,row.nonce,row.device_json,row.folder],
        )?;
        Ok(())
    }

    pub fn approve_join_attempt(
        &self,
        project: &str,
        id: &[u8; 16],
        peer: &[u8],
        decision: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(self.connection().execute(
            "UPDATE team_join_attempts SET status='approved',peer=?3,decision=?4
             WHERE project_id=?1 AND invite_id=?2 AND status='requested'",
            params![project, id, peer, decision],
        )? == 1)
    }

    pub fn close_join_attempt(
        &self,
        project: &str,
        id: &[u8; 16],
        status: &str,
    ) -> Result<bool, StoreError> {
        Ok(self.connection().execute(
            "UPDATE team_join_attempts SET status=?3,code=NULL,nonce=NULL,device_json=NULL,folder=NULL,peer=NULL,decision=NULL
             WHERE project_id=?1 AND invite_id=?2 AND status IN ('requested','approved')",
            params![project,id,status],
        )? == 1)
    }
}
