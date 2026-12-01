# Share development variables with a team

One owner publishes shared values in signed packages encrypted for each approved device. Developers keep personal overrides on their own machines. Choose a shared folder, an S3-compatible bucket, or a WebDAV collection for delivery.

## Join a project

From the project directory, the owner runs:

```sh
locket team invite Alex --profile dev
```

The owner verifies locally and sends the printed `lkjoin1_` code to the teammate. The teammate clones the repository and runs this from the directory with its `locket.toml`:

```sh
locket team join '<code>'
```

For shared-folder delivery, each person picks their local path to the same writable folder. The owner can reuse an existing configuration. Locket creates missing device keys and initializes the owner's team on first use. Pairing leaves recovery material alone.

Read the four-word phrase to each other on a call or another channel where you recognize each other. Check the project, team, role, and profiles shown by Locket. Both people must approve the same phrase. If anything differs, reject the exchange and have the owner issue a new code.

The default grant is `developer` for the project's default profile, and the code expires after 24 hours. Repeat `--profile` to grant several profiles, set `--role` to change the role, or set `--expires` to change the lifetime. Dangerous profiles require separate consent.

Ctrl-C leaves the pairing saved. The teammate resumes with `locket team join`. The owner runs `locket team pending` to see requests, or `locket team pending <invite-id>` to resume a specific invite. Use `locket team invite <invite-id> --revoke` to cancel an invite. A teammate who already approved can receive the first valid package for up to seven days after the invite expires. If a populated local profile collides with a grant, resolve the collision before starting a new pairing or use a separate store.

### Pair without a writable shared folder

Use `locket team invite Alex --manual` and `locket team join '<code>' --manual`. The prompts tell each person which signed request, reveal, and decision blocks to copy and paste. S3 and WebDAV invitations use this exchange automatically.

After both sides approve, the owner sends the encrypted `.lkpkg` file printed by Locket. The teammate imports it with:

```sh
locket team join --package /path/to/first.lkpkg
```

The import verifies the package against the saved pairing, pins the owner, and applies the first snapshot together. For a remote backend, configure read access after this step.

## Use S3-compatible storage (AWS S3, Cloudflare R2, Backblaze B2, MinIO) or WebDAV

The provider can see encrypted `.lkpkg` files, their sizes and counts, and when they transfer. It can delay or delete files. Devices verify updates against a pinned owner, decrypt their own packages, and approve commands locally.

As owner, choose an existing bucket and a prefix reserved for this project, or an existing WebDAV collection. Configure delivery before running `locket team publish`. Use an HTTPS endpoint that accepts conditional uploads with `If-None-Match: *`. Custom S3 endpoints use path-style addressing automatically.

```sh
# AWS S3
locket team remote set s3 --bucket example-team-updates --region us-east-1 --prefix app

# Cloudflare R2
locket team remote set s3 --bucket example-team-updates --region auto --prefix app \
  --endpoint 'https://<account-id>.r2.cloudflarestorage.com'

# Backblaze B2 (use the endpoint and region shown for your bucket)
locket team remote set s3 --bucket example-team-updates --region us-west-004 --prefix app \
  --endpoint https://s3.us-west-004.backblazeb2.com

# MinIO (use the region configured on your server)
locket team remote set s3 --bucket example-team-updates --region us-east-1 --prefix app \
  --endpoint https://minio.example.com

# WebDAV with Basic authentication
locket team remote set webdav --url https://dav.example.com/team/app/ \
  --auth basic --username alex
```

See the provider references for [Cloudflare R2](https://developers.cloudflare.com/r2/get-started/s3/) and [Backblaze B2](https://www.backblaze.com/docs/cloud-storage-call-the-s3-compatible-api).

Locket defaults to vault credentials for S3 and authenticated WebDAV. It prompts for secrets without echoing and encrypts the credentials in this machine's vault. For non-interactive setup, use `LOCKET_S3_ACCESS_KEY_ID`, `LOCKET_S3_SECRET_ACCESS_KEY`, and the optional `LOCKET_S3_SESSION_TOKEN`, or their AWS equivalents `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN`. For WebDAV, use `LOCKET_WEBDAV_SECRET` or `LOCKET_WEBDAV_TOKEN`. WebDAV supports `--auth bearer` for tokens and `--auth none --credentials none` for unauthenticated collections.

With `--credentials env`, supply the variables to each process that uses the backend, including the agent if it handles automatic delivery. WebDAV Basic can also read its username from `LOCKET_WEBDAV_USERNAME`. To use a shared folder through the same command tree, run `locket team remote set folder /path/to/shared-folder`.

After joining, use the authenticated bucket, prefix, region, and endpoint with your own read credentials, or the verified WebDAV collection URL with your own authentication settings.

```sh
locket team remote set s3 --bucket example-team-updates --region us-east-1 --prefix app
locket team remote set webdav --url https://dav.example.com/team/app/ --auth basic --username alex
```

For AWS S3, use a dedicated bucket for team updates. Grant developers only `s3:ListBucket` on that bucket and `s3:GetObject` for packages under the project prefix. Add `s3:PutObject` to the object statement for the owner. If the owner uses pruning, also grant the owner `s3:DeleteObject` for packages under that prefix. Bucket-level list permission also lets S3 report a missing object when Locket checks before upload. Use equivalent scoped credentials with other providers. See [AWS S3 policy examples](https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-policies-s3.html) and the [HeadObject reference](https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-team-updates"
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::example-team-updates/app/*.lkpkg"
    }
  ]
}
```

```sh
locket team remote test
locket team remote status
locket team remote clear
```

`test` checks connectivity and package listing. `status` shows the configured backend without credentials. `clear` stops delivery on this machine and removes stored backend credentials. It keeps the owner pin and authenticated history.

## Prune packages

The pinned owner can run `locket team remote prune [--keep-epochs N] [--dry-run]` on the configured backend. Use `--dry-run` to preview deletions as JSON. Pruning considers remote packages recorded in the owner's outbox. For each active recipient, it keeps the five newest delivered epochs by default, and `--keep-epochs N` must be at least one. It removes every recorded remote package for a removed or revoked recipient, including packages whose delivery was never marked complete.

Choose a retention window that covers devices that sync infrequently. Established devices need their predecessor chain to verify new updates. Pruning also deletes the affected outbox entries. If a device missed a pruned predecessor, restore it from a backup of the encrypted packages before retrying.

## Receive updates

While unlocked, the owner's agent publishes changed shared values, and teammates' agents check for verified updates periodically. To publish immediately, run `locket team publish` or choose **Publish updates now** in the desktop **Team Sync** panel. Teammates can choose **Apply verified updates**. **Disconnect backend** stops local delivery and removes stored backend credentials while keeping the owner pin and authenticated history. Command approvals and `locket.toml` stay local.

```sh
locket team sync status
locket team sync now
locket team sync disable
```

Publishing warns when a shared profile contains personal Global Vault links. The warning lists the local variable names. Supply team-managed values for variables teammates or CI should receive in the package. Teammates can also set their own local copies. [Global Vault links and duplicate values](specs/project-cli.md#global-vault-links-and-duplicate-values)

Status reports the last verified update. The backend can withhold newer updates. The owner retains exact encrypted packages in the outbox, and `locket team publish` restores missing files that are still recorded there. First-join packages must be unexpired. Established devices can verify older predecessors while keeping their pinned history, so retain the owner pin and history when investigating a rollback warning.

Dangerous profiles require explicit local consent to automatic delivery and retain their per-run confirmation. Signed membership and key updates still advance while values wait encrypted. Save `--allow-dangerous` when configuring the backend to consent to automatic delivery on this machine. Re-importing a duplicate join package never releases held values.

Inspect held profile metadata.

```sh
locket team sync pending
```

If a populated local profile has the same name as an incoming team profile, rename the local profile. Its ID, keys, and history stay intact.

```sh
locket team sync rename-local-profile INCOMING_PROFILE_ID LOCAL_PROFILE_ID dev-personal
```

After retry, policies, `default_profile`, and `lk://` references that use the old name point to the incoming team profile. Review those references before using it.

If a different local shared value has the same name as an incoming value, preserve the local value as a personal override.

```sh
locket team sync keep-local-value INCOMING_PROFILE_ID LOCAL_SECRET_ID
```

The command refuses to replace an existing personal override. Configure a delivery backend, then run `locket team sync now` to retry against the current signed checkpoint and saved local consent. The desktop offers the same explicit collision controls. An empty colliding local profile can be archived automatically. A remote rename of an existing profile ID retains its local name.

Personal values continue to override team values. Choose which value to keep when edits conflict.

```sh
locket team sync resolve SECRET_ID keep-local
locket team sync resolve SECRET_ID take-team
```

Value conflicts and held profiles are counted separately. Stale conflict packages cannot bypass a profile hold or restore revoked scope.

## Remove access

Use `locket team remove` for a member or `locket team revoke-device` for a device. Locket rotates affected profile encryption keys and publishes the updated roster to remaining recipients. If delivery is pending, run `locket team publish`. Prune the removed recipients' recorded remote packages, and rotate credentials at their providers because former recipients may still have copies. If the signing identity changes, verify and pin the new owner fingerprint independently. Authenticated owner handover is unavailable.

## Validation boundary

Independent synthetic stores test package integrity, owner and recipient binding, atomic apply, ordering, and replay rejection. Real iCloud, OneDrive, Dropbox, network shares, multi-person fingerprint comparisons, and clean-machine installation need separate acceptance runs.

Use the [team acceptance checklist](team-acceptance.md) for a synthetic two-device provider trial and an observed first run.
