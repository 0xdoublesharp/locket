//! Wire formats for the two-step team join.
#![allow(missing_docs, clippy::missing_errors_doc)]

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::team_package::DeviceIdentity;

pub const CODE_PREFIX: &str = "lkjoin1_";
pub const MESSAGE_PREFIX: &str = "lkjoinmsg1_";
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const DELIVERY_GRACE: i64 = 7 * 86400;

const REQUEST: &[u8] = b"locket-join-req-v1\0";
const REVEAL: &[u8] = b"locket-join-rev-v1\0";
const CONFIRM: &[u8] = b"locket-join-cnf-v1\0";
const REJECT: &[u8] = b"locket-join-rej-v1\0";
const OWNER_REJECT: &[u8] = b"locket-join-orej-v1\0";
const WORDS: &str = include_str!("bip39-english.txt");

pub type InviteId = [u8; 16];
pub type Hash = [u8; 32];
pub type Nonce = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("invalid team pairing code or message")]
pub struct JoinError;
type Result<T> = std::result::Result<T, JoinError>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryHint {
    Manual,
    Folder,
    S3 {
        bucket: String,
        region: String,
        prefix: String,
        endpoint: Option<String>,
        path_style: bool,
    },
    #[serde(rename = "webdav")]
    WebDav {
        url: String,
    },
}

impl DeliveryHint {
    #[must_use]
    pub const fn requires_manual(&self) -> bool {
        !matches!(self, Self::Folder)
    }

    fn valid(&self) -> bool {
        let safe_text = |value: &str| {
            !value.chars().any(|character| {
                character.is_control()
                    || matches!(
                        character,
                        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                    )
            })
        };
        let safe_url = |value: &str| {
            safe_text(value)
                && url::Url::parse(value).is_ok_and(|url| {
                    matches!(url.scheme(), "https" | "http")
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                })
        };
        match self {
            Self::S3 { bucket, region, prefix, endpoint, .. } => {
                !bucket.is_empty()
                    && !region.is_empty()
                    && [bucket, region, prefix].into_iter().all(|s| safe_text(s))
                    && endpoint.as_deref().is_none_or(safe_url)
            }
            Self::WebDav { url } => safe_url(url),
            Self::Manual | Self::Folder => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantedProfile {
    pub id: String,
    pub name: String,
    pub dangerous: bool,
}

impl GrantedProfile {
    /// Returns the sanitized profile label used in pairing approval prompts.
    #[must_use]
    pub fn prompt_label(&self) -> String {
        let mut label = display_name(&self.name);
        if self.dangerous {
            label.push_str(" (dangerous)");
        }
        label
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub v: u8,
    pub project_id: String,
    pub team_id: String,
    pub invite_id: InviteId,
    pub owner_fingerprint: String,
    pub expires: i64,
    pub delivery_hint: DeliveryHint,
    pub role: String,
    pub profiles: Vec<GrantedProfile>,
}

impl Context {
    fn validate(&self) -> Result<()> {
        let valid_text = |value: &str| !value.is_empty() && !value.chars().any(char::is_control);
        let names: std::collections::BTreeSet<_> = self.profiles.iter().map(|p| &p.name).collect();
        if self.v != 1
            || !valid_text(&self.project_id)
            || !valid_text(&self.team_id)
            || self.owner_fingerprint.len() != 64
            || HEXLOWER.decode(self.owner_fingerprint.as_bytes()).is_err()
            || self.expires <= 0
            || self.expires.checked_add(DELIVERY_GRACE).is_none()
            || !self.delivery_hint.valid()
            || !matches!(self.role.as_str(), "developer" | "maintainer" | "read-only")
            || self.profiles.is_empty()
            || names.len() != self.profiles.len()
            || self.profiles.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || self.profiles.iter().any(|p| !valid_text(&p.id) || !valid_text(&p.name))
        {
            return Err(JoinError);
        }
        Ok(())
    }

    pub fn hash(&self) -> Result<Hash> {
        self.validate()?;
        Ok(Sha256::digest(encode(self)?).into())
    }

    #[must_use]
    pub const fn cutoff(&self) -> i64 {
        self.expires.saturating_add(DELIVERY_GRACE)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Code {
    pub ctx: Context,
    pub commitment: Hash,
}

impl Code {
    pub fn new(ctx: Context, owner_nonce: &Nonce) -> Result<Self> {
        let commitment = commitment(&ctx, owner_nonce)?;
        Ok(Self { ctx, commitment })
    }

    pub fn encode(&self) -> Result<String> {
        self.ctx.validate()?;
        Ok(format!("{CODE_PREFIX}{}", BASE64URL_NOPAD.encode(&encode(self)?)))
    }

    pub fn decode(code: &str) -> Result<Self> {
        let code: Self = decode(&decode_block(code, CODE_PREFIX)?)?;
        code.ctx.validate()?;
        Ok(code)
    }
}

fn commitment(ctx: &Context, nonce: &Nonce) -> Result<Hash> {
    ctx.validate()?;
    hash(b"locket-join-commit-v1", &[&encode(ctx)?, nonce])
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| JoinError)?;
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub project_id: String,
    pub invite_id: InviteId,
    pub context_hash: Hash,
    pub device: DeviceIdentity,
    pub nonce: Nonce,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reveal {
    pub request: Request,
    pub owner: DeviceIdentity,
    pub owner_nonce: Nonce,
    pub sealed_names: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub project_id: String,
    pub invite_id: InviteId,
    pub transcript_hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerReject {
    pub project_id: String,
    pub invite_id: InviteId,
    pub context_hash: Hash,
    pub owner: DeviceIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    Request(Request),
    Reveal(Reveal),
    Confirm(Decision),
    Reject(Decision),
    OwnerReject(OwnerReject),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub body: Body,
    signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Names {
    pub owner_label: String,
    pub team_name: String,
    pub project_name: String,
}

impl Names {
    pub fn seal(&self, device: &DeviceIdentity) -> Result<Vec<u8>> {
        if !device.valid() {
            return Err(JoinError);
        }
        crate::encrypt_bundle_payload_for_age_recipients(&encode(self)?, &[device.sealing_key])
            .map_err(|_| JoinError)
    }

    pub fn open(bytes: &[u8], key: &[u8; 32]) -> Result<Self> {
        let plaintext = crate::decrypt_bundle_payload_with_x25519_secret_zeroizing(bytes, key)
            .map_err(|_| JoinError)?;
        let mut names: Self = decode(&plaintext)?;
        for name in [&mut names.owner_label, &mut names.team_name, &mut names.project_name] {
            *name = display_name(name);
        }
        Ok(names)
    }
}

#[must_use]
pub fn display_name(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(120)
        .collect()
}

impl Request {
    pub fn new(ctx: &Context, device: DeviceIdentity, nonce: Nonce) -> Result<Self> {
        Ok(Self {
            project_id: ctx.project_id.clone(),
            invite_id: ctx.invite_id,
            context_hash: ctx.hash()?,
            device,
            nonce,
        })
    }

    pub fn matches(&self, ctx: &Context) -> Result<bool> {
        Ok(self.project_id == ctx.project_id
            && self.invite_id == ctx.invite_id
            && self.context_hash == ctx.hash()?
            && self.device.valid())
    }
}

impl Reveal {
    /// The caller must authenticate the message before displaying its names.
    pub fn transcript(&self, code: &Code, request: &Request) -> Result<Hash> {
        if &self.request != request
            || !request.matches(&code.ctx)?
            || !self.owner.valid()
            || self.owner.fingerprint != code.ctx.owner_fingerprint
            || commitment(&code.ctx, &self.owner_nonce)? != code.commitment
        {
            return Err(JoinError);
        }
        hash(
            b"locket-join-tx-v1",
            &[
                &request.context_hash,
                &identity(&self.owner)?,
                &identity(&request.device)?,
                &self.owner_nonce,
                &request.nonce,
            ],
        )
    }
}

impl Decision {
    #[must_use]
    pub fn new(ctx: &Context, transcript_hash: Hash) -> Self {
        Self { project_id: ctx.project_id.clone(), invite_id: ctx.invite_id, transcript_hash }
    }
}

impl OwnerReject {
    pub fn new(ctx: &Context, owner: DeviceIdentity) -> Result<Self> {
        Ok(Self {
            project_id: ctx.project_id.clone(),
            invite_id: ctx.invite_id,
            context_hash: ctx.hash()?,
            owner,
        })
    }

    pub fn matches(&self, ctx: &Context) -> Result<bool> {
        Ok(self.owner.valid()
            && self.owner.fingerprint == ctx.owner_fingerprint
            && self == &Self::new(ctx, self.owner.clone())?)
    }
}

impl Body {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Request(r) => fields(
                REQUEST,
                &[
                    r.project_id.as_bytes(),
                    &r.invite_id,
                    &r.context_hash,
                    &identity(&r.device)?,
                    &r.nonce,
                ],
            ),
            Self::Reveal(r) => fields(
                REVEAL,
                &[
                    r.request.project_id.as_bytes(),
                    &r.request.invite_id,
                    &r.request.context_hash,
                    &identity(&r.owner)?,
                    &identity(&r.request.device)?,
                    &r.request.nonce,
                    &r.owner_nonce,
                    &Sha256::digest(&r.sealed_names),
                ],
            ),
            Self::Confirm(d) | Self::Reject(d) => fields(
                if matches!(self, Self::Confirm(_)) { CONFIRM } else { REJECT },
                &[d.project_id.as_bytes(), &d.invite_id, &d.transcript_hash],
            ),
            Self::OwnerReject(r) => {
                identity(&r.owner)?;
                fields(OWNER_REJECT, &[r.project_id.as_bytes(), &r.invite_id, &r.context_hash])
            }
        }
    }

    const fn embedded_signer(&self) -> Option<&DeviceIdentity> {
        match self {
            Self::Request(request) => Some(&request.device),
            Self::Reveal(reveal) => Some(&reveal.owner),
            Self::OwnerReject(reject) => Some(&reject.owner),
            Self::Confirm(_) | Self::Reject(_) => None,
        }
    }
}

impl Message {
    pub fn sign(body: Body, key: &SigningKey) -> Result<Self> {
        if body.embedded_signer().is_some_and(|id| id.signing_key != key.verifying_key().to_bytes())
        {
            return Err(JoinError);
        }
        let signature = BASE64URL_NOPAD.encode(&key.sign(&body.signing_bytes()?).to_bytes());
        Ok(Self { body, signature })
    }

    pub fn verify(&self, signer: &DeviceIdentity) -> Result<()> {
        if !signer.valid() || self.body.embedded_signer().is_some_and(|id| id != signer) {
            return Err(JoinError);
        }
        let key = VerifyingKey::from_bytes(&signer.signing_key).map_err(|_| JoinError)?;
        let signature = BASE64URL_NOPAD.decode(self.signature.as_bytes()).map_err(|_| JoinError)?;
        let signature = Signature::from_slice(&signature).map_err(|_| JoinError)?;
        key.verify_strict(&self.body.signing_bytes()?, &signature).map_err(|_| JoinError)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode(bytes)
    }

    pub fn paste_block(&self) -> Result<String> {
        Ok(format!("{MESSAGE_PREFIX}{}", BASE64URL_NOPAD.encode(&self.encode()?)))
    }

    pub fn from_paste(block: &str) -> Result<Self> {
        Self::decode(&decode_block(block.trim(), MESSAGE_PREFIX)?)
    }
}

pub fn phrase(transcript: &Hash) -> Result<String> {
    let sas = hash(b"locket-join-sas-v1", &[transcript])?;
    let leading = u64::from_be_bytes(sas[..8].try_into().map_err(|_| JoinError)?);
    [53, 42, 31, 20]
        .into_iter()
        .map(|shift| WORDS.lines().nth(((leading >> shift) & 2047) as usize).ok_or(JoinError))
        .collect::<Result<Vec<_>>>()
        .map(|words| words.join("-"))
}

fn identity(id: &DeviceIdentity) -> Result<Vec<u8>> {
    if !id.valid() {
        return Err(JoinError);
    }
    fields(b"", &[id.id.as_bytes(), &id.signing_key, &id.sealing_key])
}

fn fields(domain: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>> {
    let mut bytes = domain.to_vec();
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| JoinError)?;
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(field);
    }
    Ok(bytes)
}

fn hash(domain: &[u8], values: &[&[u8]]) -> Result<Hash> {
    Ok(Sha256::digest(fields(domain, values)?).into())
}

// The compact JSON schema has fixed struct field order and no maps. Require byte-for-byte
// canonical encodings, so a saved code has precisely one identity across resume and replay.
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| JoinError)?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(JoinError);
    }
    Ok(bytes)
}

fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(JoinError);
    }
    let value = serde_json::from_slice(bytes).map_err(|_| JoinError)?;
    if encode(&value)? != bytes {
        return Err(JoinError);
    }
    Ok(value)
}

fn decode_block(block: &str, prefix: &str) -> Result<Vec<u8>> {
    let body = block.strip_prefix(prefix).ok_or(JoinError)?;
    if body.len() > MAX_MESSAGE_BYTES.div_ceil(3) * 4 {
        return Err(JoinError);
    }
    BASE64URL_NOPAD.decode(body.as_bytes()).map_err(|_| JoinError)
}

#[cfg(test)]
mod tests;
