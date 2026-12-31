# Resident keys: the operator's guide

The key file `/var/lib/pigloros/resident-keys.v1` holds the keys that protect the stored words of
rooms and the data of people. Destroying a key makes what it protects unreadable, in the database
and in every database backup. That only works while no old copy of the key file is left, so:

- the key file is in no backup of yours;
- its backup is a sealed copy that the host writes to a **second place**, which only the
  **recovery key** opens;
- the recovery key is kept off the host.

The running Gateway reads the key file when `serve` is given `--require-local-erasure`. Once a host
has a key file, a `serve` without that option is refused.

The content of people's Preferences and OptionSpecs is stored under their keys. A Gateway without
resident keys refuses to create one (`409 incompatible-profile`) rather than store it in clear text.

**Not yet:** nothing that people say or that residents remember is stored under these keys.

## Before you start

- A Linux host with systemd 254 or later, the program at `/usr/bin/piglor-gateway` and the service
  user `pigloros`.
- Local erasure set up, as [the Gateway README](../apps/piglor-gateway/README.md#local-erasure-authority)
  says. Without its erasure identity `switch-on` is refused: a deletion that has to be repeated
  could never be asked for. A database from before Local erasure was provisioned has no identity
  either; after putting one back, run `provision-local-erasure` again and sign and install the new
  bundle.
- The script, installed as root:

  ```bash
  install -m 0755 deploy/systemd/piglor-gateway-resident-keys.sh \
    /usr/local/sbin/piglor-gateway-resident-keys
  ```

Every command of this host runs through the script, as root. It runs the program as `pigloros`
under the unit `piglor-gateway-resident-keys-<command>.service`, which alone is given the file key.
Paths are absolute. None may lie under a home or temporary directory, which the units can't reach,
and the database and the second place need a directory of their own, not `/`. **Every command but
`status` needs the Gateway stopped.**

| Exit code | Meaning |
|---|---|
| 0 | done |
| 80 | refused, and nothing was changed |
| 81 | an earlier, interrupted run was finished, and what you asked for wasn't done: run it again if it is still needed |
| other | failed or unknown. Read what it says and run the same command again; an interrupted command goes on where it stopped |

## What to keep, and where

Keep these together, in two places that are off the host and away from the database backups:

- the recovery key;
- the checking key that `set-up-backup`, a restore or starting again shows;
- the latest receipt that `status` shows. It replaces your earlier ones. Without it, an old copy
  from before a deletion can be accepted at a restore.

**Leave out of whole-machine backups and snapshots:** the key file, `/etc/credstore.encrypted` and
the systemd host secret `/var/lib/systemd/credential.secret`. With the key file and the database set
back together, the host can't notice that a deletion was undone. Deleted files can leave traces on
an SSD.

**A database backup may be at most 365 days old.** After that the key file may have dropped the
entries that say what to delete from it. Destroy every database that you have taken out of use.

**The second place** is a directory on **another disk** than the database and the key file, or on
another machine or removable media. It must not be on the root file system. The host can't tell
whether two file systems share one disk, so check that yourself. **Turn its version history off**,
and don't snapshot it: an old version of the copy can bring a deleted key back. Make it for the
service user alone:

```bash
install -d -o pigloros -g pigloros -m 0700 /mnt/keys/gateway
```

## Switching keys on

**Before you start**, set up Local erasure completely, with its bundle signed and installed: the
Gateway must already run with `--require-local-erasure` and with the credentials that
[Local erasure](../apps/piglor-gateway/README.md#serving-with-the-local-erasure-authority) needs,
both given in a drop-in of `piglor-gateway.service`. Once keys are on, the Gateway doesn't start
without them, so the town would stay down until that setup is finished.

1. Stop the Gateway: `systemctl stop piglor-gateway`.
2. `piglor-gateway-resident-keys switch-on /var/lib/pigloros/gateway.db`

The script makes the file key as the credential
`/etc/credstore.encrypted/pigloros.resident-keys.cred`, bound to this host's TPM chip if it has a
usable one. Without one it warns: a copy of the disk then holds everything.

3. If the Local Principal document has a `[consent]` table, record the consents now, while the
   Gateway is stopped, as [Consents](../apps/piglor-gateway/README.md#consents) says. Before the
   backup is set up this needs no confirmed copy.
4. Start the Gateway again.

## Setting up the backup and proving it

1. On a machine that is offline: `piglor-gateway resident-keys make-recovery-key <public-key-file>`.
   It shows the private key once; write it down or print it, and type it back in. Take only the
   public key file to the host.
2. `piglor-gateway-resident-keys show-second-place <database> <second-place>` writes nothing and
   prints the source and mount point it found. Check that the source is the disk you mean. Under the
   unit's sandbox the mount point may be the directory itself, so it is the source that tells the
   disk.
3. `piglor-gateway-resident-keys set-up-backup <database> <recovery-public-key> <second-place>
   <source> <mount-point>`, with the source and mount point as printed. It refuses anything else.
4. Start the Gateway, or restart it: it writes the copy there. Then stop it.

   The shipped `local-erasure.conf` and `air-gapped-local-erasure.conf`, and the samples for
   [Local Fork admission](../apps/piglor-gateway/README.md#serving-with-the-local-erasure-authority)
   and [Decision Previews](guides/setup-guide.md#decision-previews), already name
   `/mnt/keys/gateway`. With the second place mounted there you add nothing.

   For another directory, add the sample of the host's mode below, with your directory, as
   `/etc/systemd/system/piglor-gateway.service.d/zz-resident-second-place.conf`, then run
   `systemctl daemon-reload` before you start the Gateway.

   For a Local host:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db --require-local-erasure --require-export-signer --resident-second-place /media/keys/gateway
   ReadWritePaths=-/media/keys/gateway
   ```

   For an Air-Gapped host:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-air-gapped-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db --require-local-erasure --require-export-signer --bundle /usr/share/pigloros/closure --resident-second-place /media/keys/gateway
   ReadWritePaths=-/media/keys/gateway
   ```

   **This `ExecStart` replaces every other one.** systemd can't add an option to an `ExecStart`,
   and the program takes the second place from nowhere else. It reads the drop-ins in the order of
   their names and keeps the last `ExecStart`, so this file overrides the one of
   `local-erasure.conf`, `local-fork-admission.conf` and `zz-previews.conf`. Their other lines,
   such as the credentials, still apply. Add to the line above whatever else the host serves with:

   - Local Fork admission: `--require-local-fork-authority`.
   - [Decision Previews](guides/setup-guide.md#decision-previews) turned on (`zz-previews.conf`,
     Local only): `--allow-positive-registration`. From then on this file decides: to turn previews
     off, take the option out here too.
   - Any other option of the present `ExecStart`, such as `--allowed-host` or `--network-grant`.

   `systemctl show --property=ExecStart piglor-gateway.service` shows the line the host runs.
   Read it before you add the file and after: only the second place may differ. Give
   `piglor-gateway-local-principal-provision.service` the same directory, as
   [Consents](../apps/piglor-gateway/README.md#consents) says.
5. On the offline machine: `piglor-gateway resident-keys open-copy <copy-file> <checking-key>` with
   the file `resident-keys.v1.copy` from the second place. It asks for the recovery key and shows a
   check code and no key.
6. `piglor-gateway-resident-keys enter-check-code <database> <check-code>`.

Proving a copy therefore takes two stops of the town. Until a copy is confirmed and its code is
entered the backup isn't proven, and `switch-on`, the backup commands and `status` say so:

> No proven backup of the key file. If the key file is lost, everything people did on this host
> becomes unreadable for good.

Nothing is refused for this reason.

## The status

`piglor-gateway-resident-keys status` runs while the Gateway runs. It prints whether deletions are
final, the latest receipt, the checking key, whether the backup is proven, the ready keys and the
last restore. It holds no key, code or id of a person or room. While another command holds the key
file and there is no status of a running Gateway, it says so; try again.

**A deletion is final** only once the copy that holds it is confirmed. If the key file is lost
before that, a restore can bring the key back.

## A key that can't be deleted

An erasure destroys the person's key first. If the key file refuses, because its deletion log is full
or the file can't be written, the rest of their data is erased at once and the Gateway tries the key
again until it works. A full log can keep refusing for a year or more. Until then:

- their request stays open without a receipt;
- they can't ask for another erasure or agree to be remembered;
- the erasure bundle can't be replaced by a routine rotation. If the present bundle expires
  meanwhile, new erasures are refused for everyone.

`status` says how many keys are stuck, since when, why and until when the bundle holds.

**First mend the cause.** If the file can't be written, make it writable: the Gateway then deletes
the key and the request gets its receipt. If the key stays, restart the Gateway. A full log takes
the key once old entries are dropped.

Only if the bundle has to be replaced before that: revoke the old signer key and rotate after a
compromise, as [the Gateway README](../apps/piglor-gateway/README.md#local-erasure-authority) says.
**This abandons the stuck request.** It can never be signed again and never gets a receipt. The
person can then ask for another erasure.

## The recovery key

Change it once a year, after every restore, and at once if it may have leaked:
`piglor-gateway-resident-keys change-recovery-key <database> <recovery-public-key>`, then prove the
new copy as above, then destroy the old private key. Changing it protects later copies only: the
keys in a stolen old copy still open what they protect.

## When something goes wrong

| What happened | What to do |
|---|---|
| The second place is away | Bring it back, or name another with `add-second-place`. Keys in use keep working; a deletion stays not final |
| You use a new disk or directory | `add-second-place <database> <second-place> <source> <mount-point>`, prove the copy, and destroy the copy at the old place |
| The recovery key is lost, the host is alive | Nothing is lost yet. Make a new one and use `change-recovery-key` |
| The key file is lost, damaged or older than the database says | Restore it, or start again |
| The second place holds a copy that the host may not replace | The key file is old, or another host wrote the copy: restore from that copy, or remove it |
| The database is older than the key file, or not this town's | Put the right database back, or confirm this one |
| Keys that the database assigns are missing | Put the right key file or database back, restore, or start again |
| The database is too old to know what to delete, or is damaged | Put a newer or another database back. Nothing else clears this |
| The host is lost, and with it the recovery key or the copy | The words, the memories about people and the provenance keys are gone; the town's acts and history stay. Start again |

A command that needs the key file as it was never changes one that is older than the database says.

### A restore

Switch the old host off for good, and put the database back first. Mount the second place. Then, at
a terminal:

```bash
piglor-gateway-resident-keys restore <database> <second-place> <checking-key> "<receipt>"
```

Give `none` for the receipt if you have none; that is recorded. The program compares what would be
lost with what you agreed to, so the first run may refuse and name an agreement to add at the end.
It asks for the recovery key last, without showing it, and at most three times.

A restore is refused over a readable key file of this host with the same or a higher number, or with
another file id. To go back on purpose, move that file away by hand; this can't be undone, because
the file that was moved away can't be opened afterwards.

Afterwards:

- prove the copy again, because the check code counts as not entered;
- change the recovery key, which was typed on this host;
- keep the old checking key until the next copy is confirmed, then destroy it: a restore gives no
  receipt of its own;
- confirm the database if a start asks for it. After a restore the number of unknown keys includes
  the ready ones, at most 48 for each use. A higher number means that the database lacks rooms or
  people.

If a restore is interrupted, run the same command again.

### Confirming a database

`piglor-gateway-resident-keys confirm-database <database>` refuses and shows how many handed-out
keys the database doesn't know. Run it again with that number at the end to destroy them. A newer
database can't use them afterwards.

### Starting again

For keys that can't be restored. With a key file that the host's credential opens:

```bash
piglor-gateway-resident-keys start-again <database>
```

Without one:

```bash
piglor-gateway-resident-keys start-again-without-old-file <database> [<recovery-public-key>] [unreadable]
```

Give the public recovery key if the host has a backup, and `unreadable` if a key file is there that
can't be opened and you accept that its keys are lost.

With a backup, the copy at the second place is of the old key file and isn't overwritten: remove it.
After `start-again-without-old-file`, also set the place up again with `add-second-place`, while the
Gateway is still stopped.

The command says how many keys it recorded as gone, and how many Preference and OptionSpec revisions
no key opens that it erased now. Those read as deleted. They include the revisions of a person key
that an erasure had already deleted from the file while an older database still showed it, or that
still waited to be destroyed. Such a key isn't recorded as gone: the next start destroys it. If the
database is older than its erasure, repeat the erasure as after any older database. Revisions of a
key that the database had recorded as destroyed before aren't counted.

**Then, right away, start the Gateway, note the new receipt and back up the database.** If the next
start is refused for lost keys, start again once more, which records them.

With a backup, **no deletion is final until a new copy is confirmed.** After
`start-again-without-old-file`, prove that copy with `open-copy` and `enter-check-code`. A copy
can't be written yet, as said above.

If the old key file couldn't be read, or wasn't the newest, the new log holds only the deletions
that the database knows: destroy every older database backup, which could bring a deleted person
back.

## A credential that doesn't open

The script checks every credential before it uses it. A TPM can fail for a moment, so it stops and
removes nothing. Try again first. Only if the credential is lost for good:

- `--credential-is-lost` before the command goes on without the present credential, for a restore or
  for starting again without the old file;
- `--new-credential-is-lost` removes the new credential of an interrupted run, and only if it
  doesn't open. A key file that that run wrote can't be opened afterwards.

An interrupted run can leave a copy of the present credential, `pigloros.resident-keys.old.cred`.
If it opens while the present one is missing or doesn't open, `switch-on`, `restore` and
`start-again-without-old-file` first make it the present credential again, so nothing is lost. No
other command does that. A present credential that is there but doesn't open needs
`--credential-is-lost` even then. So does an old one that doesn't open while there is no present
one.
