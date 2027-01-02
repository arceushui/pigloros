# Gateway operator runbook

For the one person who runs one PiglorOS Gateway on one Linux host. It covers starting and
stopping, backup, upgrade, restore, rollback, a lost host, and what to watch.

Setting a host up is in
[Installing on a host](../apps/piglor-gateway/README.md#installing-on-a-host). The keys of rooms and
people are in the [resident keys guide](resident-keys-operator-guide.md). This page doesn't repeat
them.

## What you need

- A host set up as the README says: systemd 255 or newer on Linux 6.4 or newer, a TPM2 and `curl`.
- `python3` with its `sqlite3` module (SQLite 3.37 or newer), for backups. On an Air-Gapped host,
  install it before the host is cut off.
- Root on the host.
- A disk that isn't the host's own, for backups.

Install the backup script once, as root:

```bash
install -m 0755 deploy/systemd/piglor-gateway-database.py /usr/local/sbin/piglor-gateway-database
```

A host runs one of two modes, Local or Air-Gapped. The unit's `--profile` says which:
`systemctl cat piglor-gateway.service`.

## Start, stop, is it healthy

```bash
systemctl start piglor-gateway
systemctl stop piglor-gateway
systemctl is-active piglor-gateway
```

Health on a Local host:

```bash
curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

An Air-Gapped Gateway is reached only from inside its own network
([more](../apps/piglor-gateway/README.md#reaching-an-air-gapped-gateway)):

```bash
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

`{"ok":true}` is healthy. A `503` answer means that it isn't ready. `systemctl start` and `restart`
succeed also when the Gateway then refuses to start, so check health after each. These commands
wait about a minute for the answer.

The journal is the Gateway's own and keeps about a week:

```bash
journalctl --namespace=pigloros -u piglor-gateway.service
```

After a clean stop the unit is `inactive`, not `failed`, the metrics file is gone, and lines that
say `state=stopped` are normal.

### A start that is refused

The reason is in the journal, mostly on a line that starts with `Error:`.

| The journal says | What to do |
|---|---|
| `store is bound to another execution mode` | The unit's `--profile` doesn't fit this database. Check that you installed the right unit and put back the right database. An older program also says this on some newer databases: [roll back](#roll-back). Changing the mode on purpose is [`migrate-mode`](../apps/piglor-gateway/README.md#execution-mode) |
| `store execution-mode lock is unavailable` | Run `ls -l /var/lib/pigloros/gateway.db`. A link to `restore-interrupted/...`: [a restore was interrupted](#an-interrupted-restore). Otherwise another command holds the database, for example a backup or a restore. Wait for it, then start |
| `erasure host recovery failed` | The database couldn't be opened. Check that the erasure drop-in is installed if the database holds erasure requests. Otherwise [restore](#restore) |
| `local erasure bundle ...` or `erasure trust anchor was rotated` | [Local erasure authority](../apps/piglor-gateway/README.md#local-erasure-authority) |
| `no active export signing key`, `not the store's active export signing key`, `the export signer credential ...`, or the unit can't load `pigloros.gateway-export-signer` | Make the seed if the host has none, and register it with `piglor-gateway-export-signer-provision.service` ([export signing key](../apps/piglor-gateway/README.md#export-signing-key)). If registration refuses the seed because it was registered before, make a new seed first. Then start |
| `authority record is unreadable or conflicts` | [Restore](#restore) |
| `air-gapped-no-route refused` | The unit was changed. Install the shipped Air-Gapped unit again |
| `the Air-Gapped mode requires --bundle <folder>` | The unit was changed, or is older than the program. Install the Air-Gapped unit of the program's release |
| `only the Air-Gapped mode accepts --bundle` | A Local unit was changed. Install the shipped unit again |
| `the Air-Gapped bundle closure is refused: <path>: <reason>` | `/usr/share/pigloros/closure` is missing or changed. Put back the closure of the program's release, then check it with `piglor-gateway verify-bundle /usr/share/pigloros/closure` |
| `the database is newer than this program`, or `the database was not made by this version of the program` | Nothing was written, and this release can't convert the database. Install the program that made it, or [restore](#restore) a backup that this program made |

On a host with [resident keys](resident-keys-operator-guide.md), the key file can stop a start too.
Nothing is changed then.

| The journal says | What to do |
|---|---|
| `a host with resident keys serves only with --require-local-erasure` | The erasure drop-in is missing: [serving](../apps/piglor-gateway/README.md#serving-with-the-local-erasure-authority) |
| `the resident key credential is refused`, or `there is a resident key file, but the unit has no credential for it` | [A credential that doesn't open](resident-keys-operator-guide.md#a-credential-that-doesnt-open) |
| `the resident key file is lost or old` | The database notes a key file that isn't there, or a newer one. [Restore it, or start again](resident-keys-operator-guide.md#when-something-goes-wrong) |
| `the database is too old to know what to delete` | Put a newer database back: a newer backup, or a `replaced-*` copy. Nothing else clears this |
| `handed-out resident keys have no row` | Put the right database back. `confirm-database` accepts this one and destroys those keys for good |
| `active resident keys are lost`, or another message about the key file or resident keys | The message names the next step; see [When something goes wrong](resident-keys-operator-guide.md#when-something-goes-wrong) |

A resident key command that refuses is in the guide, under the same heading.

On a host with the inference service, its key file never stops the Gateway: only rooms with model
residents stay closed. The journal then has a line that starts with
`piglor-gateway provenance keys:`, and the [provenance keys guide](provenance-keys-operator-guide.md)
says what to do. The service's own journal is `journalctl -u piglor-inference`. A Gateway that fails with `status=216/GROUP` has that service's drop-in on a host
without the service.

## Back up

Make a backup:

- after the install;
- before every upgrade;
- after an erasure has its receipt. On a host with resident keys, the start after this backup also
  writes the erasure into the key file ([why it matters](#restore));
- after [starting again](resident-keys-operator-guide.md#starting-again) with new keys;
- on a schedule that you choose. Everything after the last backup can be lost.

Make the directory once, on another disk, for the service user alone:

```bash
install -d -o pigloros -g pigloros -m 0700 /mnt/backup/gateway
```

Then, each time:

```bash
systemctl stop piglor-gateway
piglor-gateway-database back-up /mnt/backup/gateway
systemctl start piglor-gateway
```

**Run no other `piglor-gateway` command while a backup or a restore runs.**

The script refuses while the Gateway or one of its units runs. It writes `gateway-<UTC time>.db`
and `gateway-<UTC time>.db.manifest.json`. Keep the two together. To check a backup later:

```bash
piglor-gateway-database check /mnt/backup/gateway/gateway-<UTC time>.db
```

**The script doesn't encrypt.** A backup holds people's data, and their actions can be read in it.
Use an encrypted disk.

The directory needs free space for the database, its `-shm` file, twice its `-wal` file, and 64 KiB.
On the host, keep free space of at least twice the database size and 128 KiB: an erasure rewrites
the whole database, and a restore keeps the old database beside the new one.

### What is not in a backup

| Not in it | What to do |
|---|---|
| The resident key file, `/var/lib/pigloros-inference`, `/etc/credstore.encrypted`, the systemd host secret | **Never back these up**, also not in a whole-machine backup or snapshot ([why](resident-keys-operator-guide.md#what-to-keep-and-where)) |
| `trust-state.db` | An old copy could bring back revoked trust. Keep the genesis TPS1 and every successor off the host |
| Your documents: `local-principal.toml`, `release-trust.toml`, the world bodies list | Keep them off the host |
| The Prediction Ledger | Only if you set `LEDGER_SOURCE`: back those files up yourself. The shipped units don't set it |
| An OwnTracks owner key | Only if you use OwnTracks. It is a key: keep it apart from the database backups |
| Local Fork admission credentials | See [Local Fork admission](../apps/piglor-gateway/README.md#local-fork-admission) |

### Destroy old backups

Destroy, with its manifest:

- every backup that is older than 365 days;
- after an erasure ([how you learn of one](#what-to-watch)), every backup made before it: it still
  holds the erased data. The content of the person's Preferences and OptionSpecs and the purposes
  of their consents are the exception: once the erasure's `deletion_final` is `true`, no copy of the
  database opens them;
- every `replaced-*` file in `/var/lib/pigloros`, as soon as you no longer need it;
- `gateway.db.restoring` and every file whose name starts with `.gateway-backup.partial`, in
  `/var/lib/pigloros` and in the backup directory. A backup or a restore that stopped part way
  leaves them, and they hold the database. Look with `ls -a`, while no backup or restore runs.

## Upgrade

Never upgrade without a backup: it is the only way back.

**This release can't upgrade a database of another store version.** It has no migration. An upgrade
keeps the data only if both programs use the same store version. If they don't, the new program
refuses to start and writes nothing, and only a program with the database's store version opens it.

Stop, back up, keep the old program and unit files, and install the new program. The `&&` stops at
the first command that fails. The new program is put in place by one rename, so an install that is
cut short leaves the old one for the next run to keep:

```bash
systemctl stop piglor-gateway \
  && piglor-gateway-database back-up /mnt/backup/gateway \
  && install -D -m 0755 /usr/bin/piglor-gateway /root/previous/piglor-gateway \
  && rm -rf /root/previous/units /root/previous/closure && mkdir /root/previous/units \
  && cp -a /etc/systemd/system/piglor-gateway* /etc/systemd/journald@pigloros.conf /root/previous/units/ \
  && sha256sum /root/previous/piglor-gateway \
  && install -o root -g root -m 0755 piglor-gateway /usr/bin/piglor-gateway.new \
  && mv /usr/bin/piglor-gateway.new /usr/bin/piglor-gateway
```

If it stopped part way, don't go on: fix the cause and run it all again. Don't run it again after it
has succeeded: it would keep the new program and units as the previous ones.

On a host with the inference service, the two programs move together too: stop
`piglor-inference` with the Gateway, keep its old program, and install `piglor-inference` of the same
version, as the [provenance keys guide](provenance-keys-operator-guide.md#before-you-start) builds
it. Start it before the Gateway, and put its old program back whenever you put the Gateway's back.

On an Air-Gapped host the program and the closure always move together. Next, from the new
[release folder](../apps/piglor-gateway/README.md#release-bundle), which holds `closure`, check the
new closure, keep the old one and put the new one in its place:

```bash
ls /usr/share/pigloros/closure/manifest.json \
  && rm -rf /usr/share/pigloros/closure.new \
  && cp -r closure /usr/share/pigloros/closure.new \
  && chmod -R u=rwX,go=rX /usr/share/pigloros/closure.new \
  && /usr/bin/piglor-gateway verify-bundle /usr/share/pigloros/closure.new \
  && rm -rf /root/previous/closure \
  && cp -a /usr/share/pigloros/closure /root/previous/closure \
  && rm -rf /usr/share/pigloros/closure.old \
  && mv /usr/share/pigloros/closure /usr/share/pigloros/closure.old \
  && mv /usr/share/pigloros/closure.new /usr/share/pigloros/closure \
  && rm -rf /usr/share/pigloros/closure.old
```

If it stops at `ls` and `/usr/share/pigloros/closure.new` is there, an earlier run moved the old
closure away and didn't finish: run `mv /usr/share/pigloros/closure.new /usr/share/pigloros/closure`.
A host that never had a closure has none to keep:
[install it](../apps/piglor-gateway/README.md#release-bundle) instead.
Don't run the block again after it has succeeded: it would keep the new closure as the previous
one.

If the release changes unit files, install them now and run `systemctl daemon-reload`. Then start
and check health (on an Air-Gapped host with [its command](#start-stop-is-it-healthy)):

```bash
systemctl start piglor-gateway
curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

If it doesn't answer, read the journal. If it says `the database was not made by this version of the
program`, the new program can't take the database over. Nothing was written: run
`systemctl stop piglor-gateway`,
`install -o root -g root -m 0755 /root/previous/piglor-gateway /usr/bin/piglor-gateway`,
put the old unit files back as under [Roll back](#roll-back) if you changed any, on an Air-Gapped
host put the old closure back with its command there, and start.

Write the old digest and the backup's name on the [record sheet](#record-sheet).
`piglor-gateway version` can print the same text for two different builds, so go by the digest.

## Restore

A restore replaces the whole database. **Everything written after the backup is lost.**

First make sure that the erasures made since the Gateway last started are recorded. On a host with
resident keys, the Gateway writes each one into the key file while it serves, and asks again only for
what is written there. A start writes any that are left because the Gateway stopped first. If the log
is full, a start can't write them either: the journal then says `the deletion log is full`, and
`/health` answers all the same. Go by your record sheet for those. If it still starts, restart it and
wait for the answer:

```bash
systemctl restart piglor-gateway
curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

On an Air-Gapped host, run this instead:

```bash
systemctl restart piglor-gateway
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

`restart` succeeds also when the start check refuses the Gateway. If `/health` doesn't answer, the
erasures that were left are not recorded and the Gateway won't ask for them: go by your record sheet.

```bash
systemctl stop piglor-gateway
piglor-gateway-database check /mnt/backup/gateway/gateway-<UTC time>.db
piglor-gateway-database restore /mnt/backup/gateway/gateway-<UTC time>.db
```

Here too, run no other `piglor-gateway` command until the restore has ended.

The script first saves the present database as `/var/lib/pigloros/replaced-<UTC time>.db`, with a
manifest. A `-wal` or `-journal` file with something in it is also kept as it was, as
`...db.found-wal` or `...db.found-journal`. If the database is damaged, every file of it is saved as
it is, with `.damaged.db` in the name. The script never starts the Gateway.

A restore needs free space for the present database, the backup and 128 KiB; a `-wal` file left by a
crash counts three times. If the present database already is the backup, only its side files are
removed. At the end the script names every `replaced-*.db` copy.

It refuses, and leaves the database as it was, when:

- the Gateway or one of its units runs;
- a provenance key command runs;
- the backup doesn't match its manifest or fails the database checks;
- the backup is of another mode than the installed unit serves;
- there isn't enough free space;
- the Gateway has never been started on this host, so there is no lock file;
- there is no resident key file. Add `--without-resident-keys` only if this host never had resident
  keys, or you restore them or start them again afterwards, as on a [lost host](#lost-host). If the
  restored database notes a key file, the Gateway doesn't start until there is one;
- a file that it would read is a symbolic link, has a second name or isn't an ordinary file.

Then:

1. `systemctl start piglor-gateway`, and check health. If the start is refused, see
   [A start that is refused](#a-start-that-is-refused). If the signer of the erasure bundle was
   changed after the backup, the bundle may not match: provision and sign it again
   ([how](../apps/piglor-gateway/README.md#local-erasure-authority)). A database from before Local
   erasure was provisioned needs the same. If the export signing key was first registered or
   replaced after the backup, start `piglor-gateway-export-signer-provision.service` before the
   Gateway. It registers the host's seed again. Give whoever checks your exports the line that it
   prints if it differs from the one that they have. They keep the old line for what it signed.
2. **Repeat every erasure made after the backup.** The restore has undone them: only what was
   sealed under a destroyed person key stays unreadable. For each one on
   your record sheet, the person asks for the erasure again through their client, whether or not
   the Gateway asks. Wait for the receipt. On a single host an erasure ends in `partial-failure`,
   which is its normal receipt.
3. **Every consent withdrawn after the backup is given again.** The person withdraws it again.
4. Make a new backup.
5. [Destroy](#destroy-old-backups) the backups that still hold erased data, and the `replaced-*`
   files.

### Which erasures the Gateway asks for

**With a resident key file**, the Gateway writes the erased person into the key file when it
destroys a key of theirs, or else soon after the erasure freezes. A person has a key once they have
a Preference, an OptionSpec or a consent. The erasure shows its client `deletion_final`: `true` once
it has its receipt and a confirmed copy of the key file, or the key file while no copy is begun,
holds it.

If such an erasure is missing from the restored database:

- every route but `/health` and the erasure routes answers `503` `erasure-repeat-required`, and the
  Fork-admission socket answers `authority-unavailable`. `/health` stays healthy;
- this lasts until the person has asked again and has the receipt. The routes then open without a
  restart;
- `piglor-gateway-resident-keys status` says how many erasures are still to be repeated, and how
  many of those nobody on this host can ask for. The latter close nothing: their data is served
  again. If it says that new erasure requests are refused, mend that first.

**It asks for nothing, and serves the erased data again without any warning:**

- on a host without a resident key file;
- for an erasure of a person who had no key, if the Gateway stopped before it wrote the erasure into
  the key file and hasn't started since. This is why the restart above comes first;
- for an erasure that didn't fit into the key file's deletion log, because the log was full;
- after the key file was restored from an older copy at the second place, for an erasure made after
  that copy was written;
- after `start-again-without-old-file`, or a start again from a key file that wasn't the newest, for
  an erasure that the database in use then didn't hold.

So go by your record sheet, never by the Gateway alone.

### What else a restore loses

- Rooms, Events, Preferences, previews, Forks and exports made after the backup. A client that
  asks for the Events of a removed Timeline gets `503` `temporarily-unavailable`, not `404`, and
  may go on retrying.
- Receipts of actions, previews and erasures made after it. A client that retries such an action
  runs it as a new one.

There is nothing to rebuild by hand: reads are worked out from the Events each time.

### An interrupted restore

While the script changes the files, `gateway.db` is a link that leads nowhere, so that nothing can
use a half restored database. If the script stops then, for example at a power cut, the link stays:

- the Gateway and the provisioning commands say
  `store execution-mode lock is unavailable`;
- `provision-local-erasure` says
  `store execution-mode binding failed: store is not bound to a gateway execution mode`;
- resident key commands that take the database say that there is no database at that path;
- `ls -l /var/lib/pigloros/gateway.db` shows
  `-> restore-interrupted/<saved copy>/<its digest>/<backup>/<its digest>`;
- `back-up` refuses.

Don't remove the link or make a file in its place. Run `restore` again:

- with the same backup, or another one, to finish;
- with `/var/lib/pigloros/<saved copy>`, to get the database from before back. A `.damaged.db` copy
  can't be restored by the script.

The script checks the saved copy first. If it says that the copy is missing or changed, move
`gateway.db` and any of its `-wal`, `-shm` and `-journal` files out of `/var/lib/pigloros`, then run
`restore` again.

A restore that stops before it makes the link leaves the old database as it was: run it again, or
start the Gateway.

## Roll back

Rolling back means: restore the backup made before the upgrade **and** put the previous program
back.

**Never open a database with a program older than the one that last served it.** The database holds
a store version, and a program refuses a database with another one. That doesn't catch everything: a
change that keeps the number goes unnoticed. That an older program starts proves nothing.

The previous program must be one that puts a store version in the database. An older one doesn't
look at it, and doesn't read the resident key file, so it never asks for an erasure again.

Do the steps in this order. First, while the newer program and its units are still in place, record
the erasures made since it last started (on an Air-Gapped host with the Air-Gapped commands under
[Restore](#restore)):

```bash
systemctl restart piglor-gateway
curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

If `/health` doesn't answer, those erasures are not recorded and the Gateway won't ask for them: go
by your record sheet. Then disable the unit, so that a reboot starts nothing:

```bash
systemctl disable --now piglor-gateway
```

If the upgrade changed unit files, put the old ones back. This also removes every Gateway unit file
and drop-in that was added since:

```bash
ls /root/previous/units/piglor-gateway.service \
  && rm -rf /etc/systemd/system/piglor-gateway* \
  && cp -a /root/previous/units/piglor-gateway* /etc/systemd/system/ \
  && cp -a /root/previous/units/journald@pigloros.conf /etc/systemd/ \
  && systemctl daemon-reload
```

On an Air-Gapped host also put the previous closure back: an older program doesn't go with a
newer closure.

```bash
ls /root/previous/closure/manifest.json \
  && rm -rf /usr/share/pigloros/closure /usr/share/pigloros/closure.new \
  && cp -a /root/previous/closure /usr/share/pigloros/closure
```

**Rolling back may not bring Air-Gapped availability back.** The trust state is never set back. If
the current trust policy has revoked the older program's execution profile, or asks for a newer
version of it, the older program's Air-Gapped profiles stay uninstalled.

Then restore while the newer program is still installed, so that the saved copy of the present
database records the program that served it. Put the previous program back and start. For
`<old digest>`, type the old digest from your [record sheet](#record-sheet). On an Air-Gapped host
the last line can't reach the Gateway: check health with [its command](#start-stop-is-it-healthy)
instead.

```bash
echo '<old digest>  /root/previous/piglor-gateway' | sha256sum -c \
  && piglor-gateway-database restore /mnt/backup/gateway/gateway-<UTC time>.db \
  && install -o root -g root -m 0755 /root/previous/piglor-gateway /usr/bin/piglor-gateway \
  && systemctl enable --now piglor-gateway \
  && curl --fail --retry 30 --retry-delay 2 --retry-connrefused http://127.0.0.1:8080/health
```

If `sha256sum` doesn't say `OK`, the saved program isn't the old one, and nothing is changed. If the
restore, the install or the `enable` fails, don't start the Gateway, whatever the script printed: fix
the cause and run the block again. The script notes that another program made the backup, which is
expected here.

Then do steps 1 to 5 under [Restore](#restore): erasures and withdrawals are undone here as well. On
an Air-Gapped host check health with [its command](#start-stop-is-it-healthy). A host with Local
Fork admission has further limits
([README](../apps/piglor-gateway/README.md#fork-classifier-profile-fcp1)).

### Rehearse it first

The drill runs both programs on a throwaway database. Use a throwaway host **that never had a
Gateway**: no `piglor-gateway` unit, no `/var/lib/pigloros` and no `/var/lib/pigloros-owner-store`.
It needs systemd 255 or newer on Linux 6.4 or newer, `sudo` without a password, and a copy of this
repository. It also needs the tool that signs your erasure bundle, `sign-conformance-report`, and
both programs must have [resident keys](resident-keys-operator-guide.md): without them the Gateway
stores no Preference.

As `<previous program>`, build `piglor-gateway` from the commit on `main` that is chosen for the drill,
`2040b380fd7b49e29c6fec86d463852c8c3b76a1`. It is for the drill only: never install it to serve.

```bash
git worktree add ../pigloros-drill-previous 2040b380fd7b49e29c6fec86d463852c8c3b76a1
(cd ../pigloros-drill-previous && cargo build --locked --release --bin piglor-gateway)
```

The program is then `../pigloros-drill-previous/target/release/piglor-gateway`. `<new program>` is
the one that you are about to upgrade to.

```bash
python3 scripts/drill_gateway_rollback.py <previous program> <new program> <signer tool>
```

It prints one JSON report: each step with `pass`, `fail` or `skipped`, the writes that a rollback
loses (only if every step passed), and whether the previous program opens the upgraded database (for
information only). If `same-program` is `true`, it showed nothing about a rollback.

## Lost host

Switch the old host off for good. You need, from off the host: the newest backup with its manifest,
the program, your documents and TPS1 files, and what the
[resident keys guide](resident-keys-operator-guide.md#what-to-keep-and-where) lists.

Gone with the host, and to be made again: the encrypted credentials, the erasure signer, the export
signing key, the trust state and the resident key file.

1. Set the new host up as in
   [Installing on a host](../apps/piglor-gateway/README.md#installing-on-a-host): program, units,
   release trust credential and trust state from the genesis TPS1.
2. Install every successor TPS1, one at a time and in order
   ([trust policy operations](../apps/piglor-gateway/README.md#trust-policy-operations)).
3. Start the Gateway once and stop it. This makes the lock file that the restore needs.
4. The restore reads the backup as `pigloros`, and files that you copied here are root's. Give the
   backup, its manifest and their directory to that user, in a place that it can reach (not below
   `/root`), and restore:

   ```bash
   chown pigloros:pigloros /mnt/backup/gateway /mnt/backup/gateway/gateway-<UTC time>.db*
   piglor-gateway-database restore --without-resident-keys /mnt/backup/gateway/gateway-<UTC time>.db
   ```

5. Make a new erasure signer and run `provision-local-erasure` with a higher `--signer-epoch`
   ([how](../apps/piglor-gateway/README.md#local-erasure-authority)); sign and install the bundle
   and the drop-in. The README also says what to do when this is refused because an erasure was
   still running. The drop-in also needs a new
   [export signing key](../apps/piglor-gateway/README.md#export-signing-key): make and register it,
   and give its new public key line to whoever checks your exports.
6. Resident keys: follow the [guide](resident-keys-operator-guide.md#a-restore). Without a copy of
   the key file, [start again](resident-keys-operator-guide.md#starting-again): every Preference and
   OptionSpec whose key is lost reads `410 deleted` from then on, and the command says how many.
   On a host with the inference service, do the same for its key file, as the
   [provenance keys guide](provenance-keys-operator-guide.md#a-restore) says.
7. Start, check health, then do the steps under [Restore](#restore).

This path has not been tried as a whole.

## What to watch

**The Gateway raises no alarm and tells nobody.** Look once a day, and after every start.

```bash
curl --fail http://127.0.0.1:8080/health
journalctl --namespace=pigloros -u piglor-gateway.service --since yesterday
cat /run/pigloros/gateway.metrics.v1
```

On an Air-Gapped host, check health this way instead:

```bash
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail http://127.0.0.1:8080/health
```

Nobody tells you that someone asked for an erasure either. The journal has a line for each request:

```bash
journalctl --namespace=pigloros -u piglor-gateway.service --since yesterday \
  | grep 'method=POST route=/v1/me/erasures status=202'
```

The line says when, not who or what. Find that out from the person, write it on the
[record sheet](#record-sheet), make a backup after the receipt and
[destroy](#destroy-old-backups) the older ones.

On a host with resident keys, also run `piglor-gateway-resident-keys status`
([what it says](resident-keys-operator-guide.md#the-status)). A key that an erasure can't delete is
[handled in the guide](resident-keys-operator-guide.md#a-key-that-cant-be-deleted).

The metrics file is rewritten every 60 seconds; read it as root. Its counters start at zero with
each start.

In the journal, look for `event=panic` and for `event=task` lines. After a panic, or a task with
`state=failed`, `panicked`, or `stopped` while the Gateway runs: keep the journal, restart, and
report it. `state=deferred` means that work was put off and is tried again; report it if it stays.
`task=shutdown state=failed` means that a stop gave up on requests that were still running.

| Signal | What to do |
|---|---|
| Creating a Preference or an OptionSpec answers `409` `incompatible-profile` | The host has no resident keys, and the Gateway stores no content in clear text: [switch them on](../apps/piglor-gateway/README.md#switch-on-resident-keys) |
| Requests answer `503` `erasure-repeat-required` | An older database was put back: [which erasures the Gateway asks for](#which-erasures-the-gateway-asks-for) |
| Metrics file missing, or `piglor_written_timestamp_seconds` more than about 2 minutes old | Is the service running? Then look for `task=metrics-file` in the journal |
| `piglor_unavailable_total` `store-down` | Restart. If it stays, check the disk and the database, then [restore](#restore) |
| `piglor_unavailable_total` `temporary`, `busy`, `too-late` | A few are normal. If they rise, look at load, disk and a running erasure: it stops all other requests while it rewrites the database |
| `piglor_unavailable_total` `erasures-closed` | You closed erasures. To open them: stop the Gateway, `runuser -u pigloros -- piglor-gateway erasure-admissions open /var/lib/pigloros/gateway.db`, start |
| `piglor_unavailable_total` `not-installed` | Expected: a request needed an execution profile or World catalogue that isn't installed. Not a fault |
| `piglor_unavailable_total` `erasure-repeat` | An older database was put back: [which erasures the Gateway asks for](#which-erasures-the-gateway-asks-for) |
| `piglor_receipt_maintenance_ready` 0; `piglor_receipt_maintenance_error`; `piglor_receipt_maintenance_state` `retrying`; `piglor_receipt_maintenance_last_success_age_seconds` above 3600 | Actions may be held back. Check disk and load; restart if it stays |
| `piglor_receipt_maintenance_phase`, `piglor_receipt_maintenance_attempts_total`, `piglor_receipt_maintenance_batches_total`, `piglor_receipt_maintenance_removed_rows_total`, `piglor_receipt_maintenance_more_may_remain` | For information |
| `piglor_erasures_unfinished`, `piglor_erasure_oldest_age_seconds` | Erasures that aren't finished. If the age keeps rising, look for `task=erasure-driver` and `event=panic` in the journal; report it if it stays. A partial failure with no retry left isn't counted |
| `piglor_append_conflicts_total`, `piglor_projection_lag_events`, `piglor_admission_seconds`, `piglor_commit_seconds` | Compare with a normal day. A steady rise points at disk or load |
| `piglor_fork_claims_total`, `piglor_evaluator_results_total` with `failed` | Note it; the Fork's own result says why |
| `piglor_log_lines_dropped_total`, `piglor_metrics_write_failures_total` | The journal or the metrics have gaps. Check the journal and `/run` |

## Limits

The limits of the API are in [`openapi.json`](../contracts/gateway/v1/openapi.json), under
`x-pigloros-limits`. These are the ones you are likely to meet.

| What | Limit |
|---|---|
| Root Timelines in one database | 64 |
| Events in one Timeline | 10,000 |
| Factual Timelines for each Principal | 16 |
| Simulated action attempts in a minute, for each Principal | 60 |
| Fork depth | 64 |
| Decision previews in one database | 5,000 |
| Subject exports in one database (a series of volumes counts once) | 1,024 |
| New subject exports in a minute, for each Principal (later volumes of a series don't count) | 8 |
| One command on the database | 5 seconds |
| Receipt and retry key of an action | 7 days |
| Journal | about 7 days and 64 MiB |
| Age of a usable backup | 365 days |

## Record sheet

Keep this off the host.

| Date | What | Note |
|---|---|---|
| | Program installed | its `sha256sum` |
| | Backup made | file name; `check` passed |
| | Erasure asked | who and which scope, so that it can be asked again after a restore |
| | Consent withdrawn | who and which, for the same reason |
| | Upgrade | old digest, new digest, backup name |
| | Restore or rollback | backup used; erasures and withdrawals repeated; files destroyed |

If you are trying this runbook for the first time, also note every step that was unclear, wrong or
missing.
