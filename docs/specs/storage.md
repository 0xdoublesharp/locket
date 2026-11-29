# Storage

This file is part of the normative Locket v1 specification. Start at [index.md](index.md).

## Storage

Default local layout:

```text
~/.locket/
  config.toml
  store.db
  master-keys.v1.json  (0600 owner-only, beside store.db; per-project master keys wrapped under root:local-v1)
  master-keys.v1.lock  (0600 owner-only, empty; cross-process writer lock for master-keys.v1.json)
  agent.sock           (Unix; on Windows: \\.\pipe\locket-agent-<sid>)
  agent.pid
```

Local per-project master keys are wrapped with XChaCha20-Poly1305 (domain-separated AAD bound to `project_id`) in `master-keys.v1.json` under a single OS Keychain wrapping key (`root:local-v1`). **Security tradeoff:** consolidating to one OS Keychain entry replaces per-project Keychain ACL prompts with a single item for multi-project unlocks, which means one OS Keychain approval for `root:local-v1` grants local access to unwrap all locally stored project master keys on this machine (appropriate for a single-user workstation; per-command grants and human-presence unlock policies remain enforced per project). Legacy pre-0.3.18 per-project `master:<project_id>` Keychain entries auto-migrate into `master-keys.v1.json` on first load and can be removed once verified with `locket doctor --prune-legacy-keychain`.

A record wrapped from a legacy item (lazy migration or `locket keychain migrate`) carries `"migrated_from_legacy": true` and `legacy_fingerprint`, an HMAC-SHA256 of the project id and the legacy key under `root:local-v1` with a domain-separated label, so it reveals nothing without the root. Records written by `store_master_key` (a new or rebuilt vault, a recovery restore) carry neither. Prune deletes a legacy item only when the record unwraps under `root:local-v1`, is marked as migrated, and its fingerprint matches the unwrapped key. Every other legacy item is kept and reported as `kept_unrelated_legacy` with its project id: a vault rebuilt under the same project id with a new key may share it with an older store whose only copy is that legacy item. Prune never reads a legacy item, so it raises no per-vault dialog, and `--dry-run` reports the same decisions. Records migrated before provenance existed carry no mark, so prune keeps their legacy items.

On Windows, 0.3.20 kept `master-keys.v1.json` in Local app data (`%LOCALAPPDATA%`). Before the first read or write of the instance's own data directory, Locket moves it once, under the wrapped-key lock and only while the new file is absent: it checks that the old file parses, copies its bytes into place atomically, and renames the old file to `master-keys.v1.json.moved-<unix seconds>` instead of deleting it. When both files exist the new one is used. `locket doctor` reports `wrapped_keys_location`: a note while the `.moved-` copy exists, and a warning while a file is still at the old location.

`master-keys.v1.json` lives in the same directory as `store.db`, so the CLI and the agent serving that store read and write the same file. When `LOCKET_HOME` is set and non-empty, the CLI uses it in place of the instance's data and config directories: `store.db`, `master-keys.v1.json`, `passphrase-fallback/`, `config.toml`, and the agent socket, pid file, and logs all live there (on Windows the agent pipe name is still per user, so a `LOCKET_HOME` CLI there reaches the per-user agent), and nothing is written to the instance directories. An agent started without a store path uses `LOCKET_HOME` when set, then the instance data directory. `LOCKET_HOME=<dir> locket agent start` binds `<dir>/agent.sock`, and a CLI with the same `LOCKET_HOME` talks only to that agent.

**Side-by-side homes.** A `LOCKET_HOME` that is not the instance's default data directory (compared after canonicalization) is a side-by-side home, used to rebuild every vault in a fresh store next to the live one before swapping folders. Its store never falls back to legacy `master:<project_id>` items, in the CLI and in the agent started under it: a vault without a wrapped key reads no legacy item and copies nothing, and fails with an error that names the project and says to run `LOCKET_HOME=<dir> locket init` for it in that home. Deleting a vault there removes only its wrapped key, never the legacy item the live store may still need; `locket keychain migrate` refuses, and `locket migrate --fleet` skips that step. Both homes share `root:local-v1`, so keys wrapped in the new home stay readable after the folders are swapped. A `LOCKET_HOME` equal to the default data directory keeps the legacy fallback. When `LOCKET_HOME` is set, `locket doctor` (text and `--json`) and `locket status` print `home`, `store`, `wrapped_keys`, and `agent_socket`, and `doctor` warns when the directory did not exist before the command or is the default data directory.

**Rebuilds and recovery envelopes.** Rebuilding a vault in a fresh store (`LOCKET_HOME=<dir> locket init` for a project already in `locket.toml`) generates a new master key, but leaves `<project>/.locket/recovery/envelope.bin` unchanged, because the live store's vault still uses the old key that the envelope holds. Init warns that the envelope belongs to a previous vault key. In the new home, `locket recover` with the old code fails safely (the recovered key does not open the new store's audit key), plain `locket recovery rotate` refuses, and `locket doctor` reports `recovery_envelope_freshness` as stale. After swapping folders, run `locket recovery rotate --reseal` in each rebuilt project to seal the new key under a new code. It keeps the old envelope as `envelope.bin.replaced-<YYYYMMDDTHHMMSS>`, which the old code still opens if the old store is ever needed again. Resealing before the swap would leave the live store's vault without a matching envelope.

Every writer holds an exclusive advisory lock on the sibling `master-keys.v1.lock` (created `0600`, never followed through a symlink, never removed) for each read-modify-write of `master-keys.v1.json`: storing a key, lazy and batch migration, deletion, and the whole verify-and-delete loop of `--prune-legacy-keychain`. Writers re-read the file under the lock and replace it atomically, so readers take no lock. Migration inserts a key only when no other writer saved one for that vault first. Keychain reads that can raise a dialog (`root:local-v1` when it exists, legacy items) happen before the lock is taken. Under the lock, a writer uses that pre-lock root (or the batch-cached one) only when it unwraps a wrapped key already in the file, because the item could have been deleted and replaced while the writer waited. Otherwise it re-reads `root:local-v1` under the lock; that read can raise a dialog, so the lock can be held while one is open. In steady state the re-read never happens. The first write into an empty file always makes it. `root:local-v1` is created only under the lock, after re-checking that it is still absent and that `master-keys.v1.json` holds no wrapped keys. Every Locket home of one instance (the default home and any side-by-side `LOCKET_HOME`) shares that one root item but has its own `master-keys.v1.lock`, so creating the root also takes the instance-wide `root-local-v1.lock` (created `0600` in the instance's agent directory, `~/Library/Application Support/locket` on macOS and `~/.locket` elsewhere, which neither `LOCKET_HOME` nor `XDG_RUNTIME_DIR` changes). A writer takes it only after its home's lock and only once it has found the root missing, then re-reads the root under it and uses a root another home created first instead of replacing it. Prune's legacy deletes also run under the lock. When the root is missing but wrapped keys exist, Locket never creates a new one, because it could not unwrap them: storing or migrating a key fails with an error that asks for the original `root:local-v1` item or recovery of each vault with `locket recover`.

### Migrating legacy Keychain items

`locket keychain migrate [--json]` wraps every store vault that has no wrapped key yet, in one pass, without unlocking any vault. Inside one root wrapping-key scope it reads `root:local-v1` once (creating it when no wrapped key exists yet; it never replaces a missing root while wrapped keys exist), plus once more under the wrapped-key lock when the first key goes into an empty file, then reads each legacy item once, wraps it, verifies the unwrap before and after the write, and saves it. Before the first Keychain access it prints `this will show up to K Keychain dialogs once; later unlocks need 1`, where `K` is the number of unwrapped vaults plus one for `root:local-v1`, plus one more while no key is wrapped yet (the re-read under the lock). It reports each vault as `migrated`, `already_wrapped`, `missing_legacy` (no legacy item, such as a passphrase-only vault), or `failed`, followed by a summary and the Keychain counters. It isn't bound by the eight-vault unlock limit, leaves legacy items in place for `locket doctor --prune-legacy-keychain`, exits `1` when any vault failed, and is idempotent: a rerun reads no Keychain item for vaults already wrapped.

**When legacy dialogs appear.** Each vault still on a legacy per-project `master:<project_id>` Keychain item costs one Keychain dialog the first time a build signed differently (such as a rebuild) reads it. That read happens on any command that loads the vault's key: `unlock`, `run`, `import`, `get --reveal`, and so on. The single `root:local-v1` item helps only once a vault is wrapped into `master-keys.v1.json`: from then on, every wrapped vault costs the one `root:local-v1` dialog per differently signed build instead of one dialog per vault. So `locket keychain migrate` front-loads the per-vault dialogs once (up to one per unwrapped vault plus `root:local-v1`), and each later build asks only for `root:local-v1`.

**Keychain approval per build.** Builds signed without an Apple Team ID get no `teamid:` entry in an item's partition list. macOS binds each Locket item's partition list to the `cdhash:` of the builds allowed to read it, so the same signing certificate does not help. Each new build therefore asks once for `root:local-v1`, and once more for every legacy `master:<project_id>` item it reads.

- Click **Always Allow**. The agent runs from the same binary as the CLI (`locket internal-agent-serve`), so that one approval adds the build's cdhash and lets both read silently for that build.
- Plain **Allow** approves one read only. The CLI reads local keys silently first, so after a plain Allow those silent reads keep failing: each run falls back to the agent and costs a Touch ID prompt.
- Rebuilds stay silent only with Team ID signing, which adds a `teamid:` partition entry that later builds of that team also match. No build without one reads Keychain items silently across rebuilds.
- Locket Desktop never reads vault keys itself.

**Rebuilding instead of migrating.** A vault can also be re-created from its `.env` files without reading its legacy item. Running `locket init` in a folder whose `locket.toml` already exists keeps that file's `project_id`, generates a new master key, and stores it wrapped under `root:local-v1`; re-import the `.env` files afterwards. In a side-by-side `LOCKET_HOME` this never reads a legacy item, and neither do `profile create` and `import --keep` after it. In the default home it reads no legacy item only when the store holds no key rows for that `project_id` (for example, a new store) and `init` is the first command run on that project. If the store still has the vault's keys, `init` loads the existing key instead, which reads the legacy item when the vault is not wrapped yet, or reports the project as already initialized. The old vault's secrets, history, and audit rows are not carried over.

**Device identity in a rebuilt home.** Device identity is per project: each project's active local device (its id and fingerprint in the `devices` table of `store.db`, with its private keys in `device-signing-v2/` and `devices/` beside it) belongs to one home. A new home creates new per-project device keys when `locket init` runs there, so a rebuilt project has a different device id and fingerprint than in the default home. Locket copies no device identity between homes. Copying `device-signing-v2/` and `devices/` alone does not carry an identity over: their envelopes are sealed with the project's master key, which the rebuild replaced, and the device rows stay in the old `store.db`. A rebuild therefore always gives each project a new device identity; for team sync, add the rebuilt device to the team the same way as any new device, and remove the old one once the old store is retired. In a side-by-side home, `locket doctor` reports one `device_identity` check counting the projects whose active local device differs from the default home's, or that has one in only one of the two homes. It is `info` (expected after a rebuild) unless either home has Team Sync configured, where it is a warning. The per-project ids and fingerprints appear only in `locket doctor --json`, as the check's `items`; it reads no key, and a redacted debug bundle reports only the counts.

**Cleaning up after a side-by-side rebuild.** From a side-by-side home, `locket doctor` also consults the default home: it opens its `store.db` read-only and reads its `master-keys.v1.json`, as `--old-store` does, and changes nothing there. Legacy items whose vault the default home still has are counted as `used_by_default_home` and are not orphans, both in `legacy_keychain_items` and in the `--include-unrelated` listing, where each item gets `default_home=used by the default home (needs this item)` (or `(wrapped there)` when the default home also wraps it) or `default_home=no`. A side-by-side home deletes no legacy item: `--prune-legacy-keychain`, with or without `--include-unrelated`, fails unless `--dry-run` is given. Run the cleanup only from the default home, after the swap, with `locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`.

`locket doctor` reports `master_key_wrapping` (the wrapped-key count; when some wrapped keys are not marked `migrated_from_legacy`, as after a rebuild, it says plain `--prune-legacy-keychain` leaves their legacy items and points to the `legacy_keychain_items` line's `--include-unrelated --old-store <old dir>` cleanup) and `legacy_only`, the number of store vaults with neither a wrapped key nor a passphrase-fallback envelope, from files alone. When `--prune-legacy-keychain` cannot read `root:local-v1` without a dialog, the check names `root:local-v1` and asks for an interactive terminal; the doctor audit row is skipped rather than failing doctor with another vault's unlock hint.

On macOS, `locket doctor` also reports `legacy_keychain_items`: the number of legacy `master:<project_id>` items, how many match a vault in the current store, `kept_unrelated` (items whose wrapped key in `master-keys.v1.json` is not marked `migrated_from_legacy`, which provenance-based prune keeps; the mark is read from the file and not verified), orphans (items with neither a vault nor a wrapped key in the current store, nor a vault in the default home when run from a side-by-side home), and whether `root:local-v1` exists. In the default home, when kept items match current vaults whose wrapped keys are not marked as migrated (rebuilt vaults), the detail adds a note such as `39 legacy items are from the pre-rebuild store and are kept until cleanup with --include-unrelated --old-store <old dir>`; the counts are unchanged. It finds them with an attributes-only Keychain search (`SecItemCopyMatching` for generic passwords under the instance's service, returning account names, never data), run with user interaction disabled, so it reads no item and raises no dialog. The search runs only when the native Keychain store is installed (the `locket` and desktop binaries), never in tests. On Linux and Windows the check is skipped as unsupported.

`locket doctor --prune-legacy-keychain --include-unrelated [--old-store <DIR>] [--dry-run]` lists every legacy item: its project id, the project name when the current store or the old store knows it, whether the current store has the vault and a wrapped key for it, whether `<DIR>/store.db` (opened read-only) still has the vault and whether `<DIR>/master-keys.v1.json` wraps it, and orphans in neither store. The old folder does not have to be gone. Each item then gets one place in the delete plan:

- **kept**: the only key of a current vault (the current store has the vault and no wrapped key for it). It is never deleted, and no flag overrides that; wrap it with `locket keychain migrate` or rebuild the vault first. Each one is listed as `kept: only key of current vault <name>`.
- **old store needs**: `<DIR>/store.db` has the vault, and `<DIR>/master-keys.v1.json` has no well-formed wrapped key for it marked `migrated_from_legacy` (an unmarked or malformed entry counts as needing it). Deleting these retires the old store: it can no longer open those vaults except through their recovery codes or backups.
- **wrapped in old store**: the old store has the vault and a well-formed wrapped key marked as migrated from the item. Locket reads that file read-only and checks the entry's shape and mark only, without reading any Keychain item.
- **orphan**: in neither store.
- **wrapped here**: the current store has its own wrapped key and the old store does not reference the vault. Without `--old-store`, no old store is checked, so a rebuilt vault's item lands here even when an old home still needs it; the plan says so above the first prompt.

Directly above each prompt the command prints that step's warnings and the counts, as in `plan: orphans 2, wrapped in old store 5, old store needs 34, kept 0` (`wrapped here N` appears when there are some). `--dry-run` prints the same plan, with the confirmations each step would ask for, and stops. Otherwise the command needs a terminal. The first step deletes the orphans and the items wrapped in the old store or here after the typed confirmation `delete <N> legacy items`. The second, separate step lists the items the old store needs, says that deleting them retires it, and deletes them only after `retire old store: delete <M> keys it needs`; any other answer keeps them and is not an error. Both steps delete under the wrapped-key lock, holding the agent startup lease and refusing an agent of another version, as prune does. It reads no item. Without `--include-unrelated`, prune deletes only provenance-verified items, as described above. In a side-by-side home both forms refuse to delete and only `--dry-run` runs (see [Cleaning up after a side-by-side rebuild](#migrating-legacy-keychain-items)).

### Keychain access counters

Each process counts the OS Keychain calls its wrapped master-key store makes in a scope: `root_reads` and `root_creates` for `root:local-v1`, `legacy_reads` for `master:<project_id>` items, and `migrated` for keys newly wrapped into `master-keys.v1.json`. A read is a load that reached an existing item, including one the user or OS refused, because each can raise a dialog. Lookups that find no item and root keys served from the scope's cache are not reads. `locket unlock` and `locket keychain migrate` print the counters, and the agent returns its own in `Unlock` and `UnlockBatch` responses, so the output shows which process touched the Keychain. `locket import --json`, `locket parity --json` (`--against` and `--project-files`) and `locket doctor --json` add a `keychain` object (`reads`, `root`, `legacy`, `migrated`, and the per-process read counts `cli` and `agent`), and `locket run --report-keychain` prints the `keychain:` line to standard error when the run ends. The CLI sums the counts from the agent's unlock replies during the command; `agent` is `null` (or `unknown` in the text line) when a reply carried none.

Use SQLite through `rusqlite`. Encrypted secret blobs live in the SQLite `blobs` table so metadata and ciphertext updates can be transactional. External blob directories are out of scope for this spec.

Each project stores recovery material under `<project>/.locket/recovery/`, outside the shared user store. Its `envelope.bin` contains the KDF metadata plus the encrypted master, device and managed automation-client keys. Keep an independent backup of this encrypted file and its recovery code. The directory must never contain plaintext keys, plaintext secrets, or the recovery code itself.

Recovery state embeds KDF TOML and the inner encrypted envelope in one `envelope.bin`, using the container specified in [crypto.md](crypto.md). Rotation syncs a new file, then atomically replaces the prior file. A crash cannot commit only one half of a pair. An `envelope.bin` without the container header, or a separate `kdf.toml`, is not read. KDF and inner envelope profile IDs must match or recovery fails closed. SQLite stores no recovery-code salt, recovery-code verifier, or recovery unwrap key. The envelope's `created_at_unix_nanos` is compared with the `created_at` of the project-scoped key rows to detect an envelope sealed before the current master key (see `recovery_envelope_freshness` in [project-cli.md](project-cli.md)). `locket recovery rotate --reseal` keeps each replaced envelope next to the new one as `envelope.bin.replaced-<YYYYMMDDTHHMMSS>` (`0600`); it is encrypted under its own code like `envelope.bin` and is never read by Locket.

Required tables:

```text
projects
project_roots
profiles
secrets
secret_versions
blobs
keys
devices
passkey_credentials
automation_clients
automation_client_private_key_refs
automation_client_nonces
teams
team_members
team_invites
command_policies
directory_grants
audit_log
imported_audit_chains
fingerprints
secret_links
local_value_fingerprints
runtime_sessions
schema_migrations
```

The `secret_links` table maps a project, profile, and local variable name to one active Global Vault target. It contains no secret value. The `local_value_fingerprints` table indexes secret versions with tags keyed by the Global Vault fingerprint key. Both tables stay in the local database and are excluded from Team Sync, CI packages, and recovery and sealed bundle exports.

Plaintext secret values must never be stored in SQLite, `config.toml`, generated files, app state, VS Code state, shell hook files, crash logs, or debug logs.

Minimum SQLite column definitions for security-critical tables:

```sql
CREATE TABLE project_roots (
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  root_hash BLOB NOT NULL CHECK (length(root_hash) = 32),
  display_path TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER,
  PRIMARY KEY (project_id, root_hash)
);

CREATE TABLE secret_versions (
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  version INTEGER NOT NULL CHECK (version >= 1 AND version <= 4294967295),
  source TEXT NOT NULL CHECK (source IN ('team-managed', 'user-local', 'machine-local')),
  origin TEXT NOT NULL CHECK (origin IN ('manual', 'imported', 'team-accept', 'profile-copy')),
  state TEXT NOT NULL CHECK (state IN ('current', 'deprecated', 'purged')),
  created_at INTEGER NOT NULL,
  deprecated_at INTEGER,
  grace_until INTEGER,
  purged_at INTEGER,
  PRIMARY KEY (secret_id, version)
);

CREATE TABLE blobs (
  secret_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  encrypted_dek BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  value_nonce BLOB NOT NULL CHECK (length(value_nonce) = 24),
  aad_schema_version INTEGER NOT NULL CHECK (aad_schema_version >= 1),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (secret_id, version),
  FOREIGN KEY (secret_id, version)
    REFERENCES secret_versions(secret_id, version)
    ON DELETE CASCADE
);

CREATE TABLE keys (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  profile_id TEXT REFERENCES profiles(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('project-metadata', 'project-audit', 'profile-secret', 'profile-fingerprint')),
  wrapped_material BLOB NOT NULL,
  nonce BLOB NOT NULL CHECK (length(nonce) = 24),
  created_at INTEGER NOT NULL,
  CHECK (
    (profile_id IS NULL AND purpose IN ('project-metadata', 'project-audit'))
    OR
    (profile_id IS NOT NULL AND purpose IN ('profile-secret', 'profile-fingerprint'))
  )
);

CREATE UNIQUE INDEX keys_project_scope_unique
  ON keys(project_id, purpose)
  WHERE profile_id IS NULL;

CREATE UNIQUE INDEX keys_profile_scope_unique
  ON keys(project_id, profile_id, purpose)
  WHERE profile_id IS NOT NULL;

CREATE TABLE automation_client_nonces (
  client_id TEXT NOT NULL REFERENCES automation_clients(id) ON DELETE CASCADE,
  nonce BLOB NOT NULL CHECK (length(nonce) = 24), -- agent-issued challenge nonce echoed in payload.auth.nonce
  request_timestamp INTEGER NOT NULL,
  seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (client_id, nonce)
);
```

`Vec<u8>` fields use SQLite `BLOB`; opaque ids and enum values use `TEXT`; `Timestamp` uses `INTEGER` UTC Unix nanoseconds; version numbers use `INTEGER` with the u32 range check above. The bootstrap may add indexes, triggers, and additional tables, but it must preserve these column meanings and constraints.

Rules:

- Use explicit transactions for operations that update metadata, encrypted blobs, fingerprints, and audit rows together.
- Record the store schema version in `schema_migrations`.
- Secret version numbers are 1-indexed. The initial version is `1`; every rotation increments by exactly one. Version `0` is invalid in CLI flags, `lk://...@vN` references, storage APIs, and import/export manifests.
- Secret updates create a new version. The current version pointer advances atomically with the encrypted blob write.
- Prior versions may remain for rotation/history, but their values are never displayed by `history`.
- `fingerprints` stores keyed fingerprints by secret id and version. It is not sufficient for leak scanning by itself and must update in the same transaction as secret metadata and blob writes.
- Denied and failed sensitive actions must also write audit rows when enough project context is available.
- `directory_grants` stores durable directory consent created by `locket allow`; live TTL grants remain in agent memory only.
- `runtime_sessions` stores non-secret execution/session metadata. Rows are inserted at spawn with `started_at`, `process_id`, and `process_start_time`; updated at exit with `ended_at` and `exit_status`. Crashed processes leave incomplete rows that `locket doctor` reports. `secret_names` are sensitive metadata and have a default 90-day retention window. `locket doctor` reports rows whose `secret_names` retention window has expired and offers to prune only the `secret_names` field, preserving session timing, policy name, pid/start-time, exit status, and audit linkage. The retention window is controlled by `runtime.session_secret_name_retention`; setting it to `off` disables storing `secret_names` in new rows rather than retaining them forever.
- `keys` stores randomly generated wrapped key material. Project-scoped rows are keyed by `(project_id, null profile_id, purpose)` for `ProjectMetadata` and `Audit`; profile-scoped rows are keyed by `(project_id, profile_id, purpose)` for `ProfileSecret` and `ProfileFingerprint`. The persisted purpose strings are `project-metadata`, `project-audit`, `profile-secret`, and `profile-fingerprint`; `KeyPurpose::Audit` serializes as `project-audit`. The master key is held by the OS keychain or recovered through the recovery envelope and is never stored in this table.
- `secrets` stores per-secret metadata including the current version pointer, source, whole-secret state (`Active` or `Deleted`), and delete timestamp where applicable. `secret_versions` stores per-version metadata keyed by `(secret_id, version)` with columns `secret_id`, `version` (u32), `source` (SecretSource), `origin` (SecretOrigin), `state` (SecretVersionState), `created_at`, `deprecated_at` (nullable), `grace_until` (nullable), and `purged_at` (nullable); `blobs` stores ciphertext keyed by `(secret_id, version)`. `secret_versions.source` is denormalized for history, diff, bundle manifest, and source-precedence workflows and must match the immutable parent `secrets.source`; writes that would make them differ fail with `StorageError`. The three tables update inside one transaction on every write. Rotation marks the prior version `SecretVersionState::Deprecated`, sets `deprecated_at = now`, and sets `grace_until = now + --grace-ttl` when a grace window is requested. `grace_until` controls how long a pinned `lk://...@vN` reference may resolve and how long scans include that deprecated value. Omitting `--grace-ttl` leaves `grace_until` null, making the deprecated version unavailable for pinned resolution and known-value scanning immediately after rotation. Purge never hard-deletes `secret_versions`; it deletes `blobs` and keyed fingerprints for the selected versions, sets those version rows to `SecretVersionState::Purged`, clears `grace_until`, and sets `purged_at = now`. Whole-secret deprecation is not a v1 lifecycle state; retiring a key uses `rm` or `purge`.
- AAD bytes are never stored as trusted data. The `blobs.aad_schema_version` field records which deterministic AAD derivation function to use; AAD is re-derived from canonical project/profile/secret/version metadata at encryption and decryption time.
- Secret rows are unique by `(project_id, profile_id, name, source)`. Runtime resolution treats `name` as the logical environment variable and applies the source precedence rules to select one active source. This permits machine-local and user-local overrides without overloading one `SecretMeta` row.
- `fingerprints` is keyed by `(secret_id, version)`. `SecretFingerprint` does not store `profile_id`; profile is obtained through the immutable `SecretMeta.secret_id -> profile_id` relationship.
- `automation_client_private_key_refs` stores `AutomationClientPrivateKeyRef` rows for Locket-managed client private keys. The table stores storage mode and local path/keychain reference metadata only, never plaintext private keys.
- `automation_client_nonces` stores recently seen signed-client challenge nonces with a unique `(client_id, nonce)` constraint so replay protection survives agent restarts. The stored nonce is the 24-byte agent-issued challenge nonce echoed in `payload.auth.nonce`, not a separate client-generated value.
- `imported_audit_chains` stores metadata for remote audit checkpoints imported from sealed bundles. When `--include-audit` is used, full remote audit rows are stored encrypted with the local project metadata key in this table as a separate chain and are never merged into the local `audit_log`. The AAD binds project id, source device fingerprint, bundle digest, checkpoint sequence, checkpoint HMAC, and `aad_schema_version`.
- SQLite must enable foreign keys, use WAL mode where available, configure a 5000 ms busy timeout by default, and run integrity checks through `locket doctor`.
- Required indexes include project/profile/name lookups for secrets, secret/version lookups for blobs and fingerprints, audit sequence ordering, trusted root hash lookup, and bundle/import conflict lookup by profile/name/version.

Schema versions:

- A new store is created at the current schema version. A store at the current version opens, and a version 6 store is upgraded in place by adding the version 7 `secrets.expires_at` and `secrets.rotate_after_days` columns and the `audit_witness_receipts` table. Locket keeps no other migrations.
- A store without a schema ledger, or older than version 6, fails with `OutdatedSchema` and is left unchanged. Move it aside and run `locket init`.
- A store with a newer version fails closed with `UnsupportedSchema`.
- Opening an existing store at the current version may create missing tables and indexes with `CREATE ... IF NOT EXISTS`; it never alters existing columns.

Component checks:

- Plaintext does not appear in SQLite rows, generated files, logs, shell hook files, or editor state.
- Concurrent writes are serialized or fail with a typed storage error.
- A schema newer than the current binary fails closed with a clear upgrade message.

Storage paths and permissions:

- `~/.locket/` is illustrative; actual platform paths come from the `directories` crate.
- Local store directories must be user-only where the platform supports it: `0700` directories and `0600` files on Unix-like systems.
- Agent sockets, recovery metadata, sealed bundles created locally, and hook files must be created with the narrowest practical permissions.
- `config.toml` may store preferences such as theme, default editor, agent autostart, update channel, reveal TTL, shell integration preferences, and UI density. It must not store secret values, wrapped keys, grant tokens, recovery material, or device private keys.
- `locket config set`/`unset` and the agent's settings writes each read, edit, and atomically replace `config.toml` under an exclusive lock on the sibling `config.toml.lock` (beside the symlink target when `config.toml` is a symlink), so neither loses the other's edit. When the agent's audit commit fails after it wrote the file, it restores the previous contents only while the file still holds what it wrote. Readers take no lock.

Config schema:

All duration strings in `config.toml`, `locket.toml`, and policy TOML use the canonical `Duration` grammar defined in [data-model.md](data-model.md) and are normalized to unsigned integer seconds in SQLite caches.

- `schema_version`: integer config schema version.
- `ui.theme`: `system | light | dark`.
- `ui.density`: `comfortable | compact`.
- `privacy.redact_names`: boolean, default `false`. When true, status-oriented surfaces replace project, profile, policy, member, device, and secret names with stable local aliases where exact names are not required for correctness. This affects tray, shell prompt, VS Code status, `locket status`, `locket context --redact-names`, redaction labels, and debug bundles. It does not alter audit rows, policy files, `.env.example`, storage keys, command execution, or local authorization decisions.
- `editor.default`: command name or absolute path, never shell-expanded.
- `agent.autostart`: boolean.
- `agent.unlock_idle` accepts a duration up to 24 hours or `off` to disable idle expiry. Default is `2h`.
- `agent.unlock_max` accepts a duration up to 24 hours. Default is `12h`. It takes precedence over the legacy alias `agent.unlock_ttl`.
- `fleet.ignore_paths`: array of absolute path globs, or globs starting with `~/` (for example `["~/Workspaces/worktrees/coolify/*"]`). `locket status --fleet --scan-unmanaged` skips each matching folder and its subtree. `*` and `?` match within a single path segment, and a `**` segment matches any number of segments. Locket rejects relative entries, `~user` entries, `.` or `..` segments, `[ ]`/`{ }` patterns and non-string entries, and names the offending entry in the error. Edit this setting directly in `config.toml`; `locket config set` does not manage it.
- `verify.log_dir`: absolute path, or a path starting with `~/`, where `locket fleet verify` writes its per-run log directories. Default: `~/Library/Logs/Locket/verify` on macOS (`Locket Dev` for the development instance), `logs/verify` under the instance's state or local data directory elsewhere, and `logs/verify` beside `store.db` when `LOCKET_HOME` or another store location is in use. Edit this setting directly in `config.toml`; `locket config set` does not manage it.
- `verify.keep_runs`: integer from 1 to 10000, default 20. After `fleet verify` creates a batch directory under `verify.log_dir`, it deletes the oldest batch directories beyond this count. Only directories named like `20261128T142233Z` (optionally with a `-N` suffix) are counted or deleted; other files, directories and symlinks are left alone. Edit this setting directly in `config.toml`.
- `runtime.session_secret_name_retention`: duration string or `off`, default `90d`. This controls how long `runtime_sessions.secret_names` are retained for local troubleshooting and audit correlation. It does not delete audit rows and does not affect whether execution audit metadata is written.
- `reveal.ttl`: duration string, default 60 seconds, capped at 5 minutes.
- `rotation.max_grace_ttl`: duration string, default 7 days, capped at 30 days by the binary. Project config may lower this cap but may not raise it above the binary maximum.
- `shell.integration`: `off | prompt-only | hook`.
- `updates.channel`: `off | stable | beta`.
- `updates.manifest_url`: HTTPS URL for signed manifests; ignored unless update checks are enabled.
- `example.auto_refresh`: boolean, default `true`. When `false`, `set`, `rotate`, `rm`, `purge`, `import`, `copy`, and `team accept` do not automatically refresh `.env.example`; use `locket emit-example` to regenerate on demand. Version-level deprecation created by `rotate --grace-ttl` does not change `.env.example` membership because the current version remains active. May be set in `config.toml` (user default) or `locket.toml` (project override); project-level wins.
- `user_verification_required_for.unlock`, `user_verification_required_for.reveal`, `user_verification_required_for.copy`, `user_verification_required_for.dangerous_profile_switch`, `user_verification_required_for.recovery`, `user_verification_required_for.team_accept`, and `user_verification_required_for.device_register`: booleans controlling non-command local user-verification gates. These settings are project-scoped when stored in `locket.toml` and user defaults when stored in `config.toml`; project policy wins over user defaults. At startup, Locket reads `[user_verification_required_for]` from `locket.toml` and writes the parsed values into `Project.user_verification_policy` in SQLite alongside the policy index refresh; `locket.toml` is the canonical source and SQLite is the working cache.
