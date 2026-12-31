# Website domains and share paths

## Website migration

The installer asks for a website domain on first installation. Empty input selects the account's existing default name. The current installation is recorded in `~/.config/salksd/active-site`; opening the menu later uses that location. Installation remains a full installation; do not use it to migrate an existing service.

Menu 6, `unbound_start.sh --change-domain example.com`, and the authenticated panel move an existing service. Menu 7, `--default-domain`, and the corresponding panel button explicitly select the account's default website domain. A normal restart follows the current location.

Set DNS to the account's **website IP**, obtained from `devil vhost list`, before migration. Cache/SSH addresses are not substitutes. The initial implementation requires A records pointing only to that IP and no AAAA records. Existing target directories or an occupied website are rejected rather than overwritten. Custom `SALKSD_STATE_DIR` layouts and symlinked service trees require manual migration.

The transaction:

1. Acquires the existing operation lock and saves the website, worker, private configuration, certificates, credentials, port records, website records, certificate metadata, and launcher.
2. Creates a separate PHP website and obtains its public HTTPS certificate through the existing platform mechanism. An HTTPS challenge must pass public CA and hostname verification and return the expected content from the new directory. No insecure HTTP fallback or `curl -k` is used.
3. Stages `~/domains/<new-domain>/` and `~/.config/salksd/<new-domain>/`, excluding the old operation lock and backup tree. Copies and compares the migration snapshot, including the launcher and complete website archive. Rejects another service's launcher, an unexpected document root, a symlink or a special file. The original website and private data remain in place at this stage.
4. Checks the candidate core and subscription, stops only the managed service, and starts it from the new directory. Ports and protocol credentials are retained. The existing port transaction is reused. A second HTTPS challenge checks the published directory before the active-location file is switched. The panel never generates an owner-token link for an unverified destination.
5. Rechecks directory identities (device and inode) and the PHP binding. Renames the old site and private state under the new private `backups/move-<id>-retired-{site,state}` paths on the same filesystem. There is no recursive deletion. Removes only the old website registration and the matching website HTTPS binding. Returns the historical snapshots to `backups/<id>` without duplicating previous migration trees, encodes historical files, then creates a fresh recovery point for the new domain.

The `move-*` directories include the old trees, bootstrap site and any failed candidates. They are outside normal retention and remain available for manual recovery. The old migration snapshot additionally retains its encoded `site.tgz`. Use `--decode-file` to read historical files; encoded storage is reversible and does not replace filesystem permissions. A pre-migration certificate can still be valid for the historical name but is not a current-name recovery point. Backup pruning is disabled during unfinished retirement.

Failures before the new site is committed retain/recover the original installation. After commitment, a retirement failure keeps the new site as current; repeating the command with the current domain resumes retirement. A forceful process kill or machine failure can leave staging directories or an operation lock; inspect the saved backups and active-location file before removing a lock or retrying. Do not delete the target directory simply to make a retry proceed.

Old subscription URLs cease to work after a successful move. Replace the hostname in client subscriptions; the owner token, share paths, expiry times and independent share credentials remain unchanged. The old domain is not retained as an alias or redirect. Platform-owned logs, external DNS and third-party caches are outside the script's access and cannot be erased by this migration.

The platform can report `/usr/home` for an account whose `$HOME` is under `/home`. Only this home boundary is resolved; symlinks within service paths are refused. The one exception is the hosting platform’s own `logs/access` link, whose exact account and domain must match. Its target is never followed. The new site keeps its own log link. The private archive stores only the old link text. Unknown top-level entries in the managed backup folder stop migration before provisioning.

The previous `storage-before` archive is moved once to the new private directory. Prior generated subscription directories and old HTTP staging files stay in the private archived state; the new site uses freshly rendered subscriptions. These archives are not deleted during the move.

## Proxy certificates

The public website HTTPS certificate is separate from TUIC/HY2's self-signed certificate. The latter and its private key move into the new private state directory. An already independent proxy identity is reused byte for byte.

If the active node certificate still names the old website, the move reissues it once using the original private key with `node.internal` as its CN and DNS SAN. This private TLS name is independent of the public website and is not resolved: the node still connects to the configured server IP. Refresh the client subscription for the new PEM or full certificate hash. Later moves reuse that certificate. Other existing independent certificates, the original fresh-install default and the explicitly labelled legacy SNI retain their prior behavior. No public CA certificate is requested for the private name.

## Recovery

Use the current domain from `~/.config/salksd/active-site` when choosing restore destinations. Decode a backup with `unbound_start.sh --decode-file PATH`; encoded `site.tgz` must be decoded before extraction with permissions preserved. Historical certificate/config files may also be encoded. Never execute an initialization/full-install command to recover a backup.

Do not restore historical `active-site`, `website.json`, an old absolute launcher path, or a historical HTTP bundle directly over a migrated live installation: those are historical records. Restore the needed service data into the **current** directory, preserve the current website and independent proxy certificate, reload identity, then regenerate the keepalive file and HTTP bundle using the current scripts. Review share expiry/revocation before restoring account state. The explicit default-domain action is the only normal operation that selects the default site again.

## Share aliases

The share form accepts an optional 8–64-character path made of ASCII letters, digits, `_` and `-`. Empty input retains the random eight-character default. The path is an access credential: use a long value that is hard to guess. Owner, legacy, active and retired paths cannot collide. Renewal preserves the alias, account and subscription URL. A revoked share needs the separate owner-only restore action, with explicit confirmation that every previous holder regains access. Restored shares start a new duration from server time. Ordinary renewal does not undo revocation. Deleted/retired paths are never reassigned.

## Platform sources

- Serv00 WWW Pages documentation: `https://docs.serv00.com/WWW/`.
- Serv00 SSL documentation: `https://docs.serv00.com/SSL/`.

The PHP type and HTTPS issuance flow remain in use. No Node.js service or additional listener is introduced by this change.
