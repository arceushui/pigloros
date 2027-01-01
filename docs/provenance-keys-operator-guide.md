# Provenance keys: the operator's guide

The inference service keeps one provenance key for each room with model residents. What these
rooms record is checked with it. The keys are in the service's own key file,
`/var/lib/pigloros-inference/provenance-keys.v1`, which the Gateway's user can't read.

This is the second key file of a host. It is kept, backed up and restored like the Gateway's, and
what the [resident keys guide](resident-keys-operator-guide.md) says of it counts here too. Read
these parts there first: [what to keep, and where](resident-keys-operator-guide.md#what-to-keep-and-where),
[the recovery key](resident-keys-operator-guide.md#the-recovery-key) and
[a credential that doesn't open](resident-keys-operator-guide.md#a-credential-that-doesnt-open).
This page says what is different.

**Not yet:** no room uses a provenance key, and the service calls no model.

A host without this service runs as before. While the service is away or its key file is refused,
only rooms with model residents are closed.

## Before you start

- A Gateway with [Local erasure](../apps/piglor-gateway/README.md#local-erasure-authority) that
  serves with `--require-local-erasure`. Without an erasure identity `switch-on` is refused.
- The program at `/usr/bin/piglor-inference`, a service user of its own, the units and the script.
  The release folder has the units and the script, but **not the program yet**: build it from the
  source of the same version as the Gateway, with
  `cargo build --release --locked -p piglor-inference`. Then, as root:

  ```bash
  install -m 0755 target/release/piglor-inference /usr/bin/piglor-inference
  useradd --system --user-group --no-create-home pigloros-inference
  install -m 0755 deploy/systemd/piglor-provenance-keys.sh /usr/local/sbin/piglor-provenance-keys
  install -m 0644 deploy/systemd/piglor-inference.service /etc/systemd/system/
  install -d -m 0755 /etc/systemd/system/piglor-gateway.service.d
  install -m 0644 deploy/systemd/drop-ins/inference-keys.conf \
    /etc/systemd/system/piglor-gateway.service.d/inference-keys.conf
  systemctl daemon-reload
  ```

  Install the drop-in only together with the service: a Gateway with it doesn't start without the
  group `pigloros-inference`.

Run every command through the script, as root. **Every command but `status` needs the Gateway and
the inference service stopped**, so the whole town stops for as long as it takes:

```bash
systemctl stop piglor-gateway piglor-inference
```

A key that is assigned while a command runs would otherwise be taken for a lost one. The script
refuses while either unit runs. The exit codes are those of the
[resident key script](resident-keys-operator-guide.md#before-you-start).

The service can't read the Gateway's database. The script asks the Gateway's program what a command
needs, and hands it over in a file below `/run` that only the service can read and that is removed
afterwards.

### Entering what the database notes

The commands of the backup and `restore` take `<noted>`: what the database notes of this key file.
You enter it yourself:

```bash
piglor-provenance-keys noted /var/lib/pigloros/gateway.db
```

It shows one `pgnoted1` text for each key file that the host has had. Give **all of them**, as
separate words at the end of the command. If you leave one out, the command can't tell that the key
file or the copy is an old one. Run `noted` again before each command, because the texts change
while the services run.

## Switching the keys on

1. Stop both services.
2. `piglor-provenance-keys switch-on /var/lib/pigloros/gateway.db`
3. `systemctl enable --now piglor-inference`, then start the Gateway. It connects, and the service
   makes its first keys.

The file key is the credential `/etc/credstore.encrypted/pigloros.provenance-keys.cred`. Leave it
and `/var/lib/pigloros-inference` out of every backup and snapshot.

## Setting up the backup and proving it

The second place needs a directory of its own, on another disk than the key file, the root and
`/var/lib/pigloros`. It may be on the same disk as the Gateway's second place:

```bash
install -d -o pigloros-inference -g pigloros-inference -m 0700 /mnt/keys/inference
```

You can use the Gateway's recovery key for both, or make another with
`piglor-gateway resident-keys make-recovery-key` on the offline machine.

1. `piglor-provenance-keys show-second-place <second-place>` prints the source and the mount point
   that it found. Check that the source is the disk you mean.
2. `piglor-provenance-keys set-up-backup <recovery-public-key> <second-place> <source>
   <mount-point> <noted>...` shows the checking key. Keep it with the recovery key; it isn't the
   Gateway's.
3. Name the directory to the service in
   `/etc/systemd/system/piglor-inference.service.d/second-place.conf`, and run
   `systemctl daemon-reload`:

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/bin/piglor-inference serve --second-place /mnt/keys/inference
   ReadWritePaths=/mnt/keys/inference
   ```

4. Start both services. The service writes a copy only while the Gateway is connected. Wait until
   `status` shows `Confirmed copy: number ...`, then stop both.
5. On the offline machine:
   `piglor-gateway resident-keys open-copy <copy-file> <checking-key>` with the file
   `provenance-keys.v1.copy` from the second place. It shows a check code and no key.
6. `piglor-provenance-keys enter-check-code <check-code> <noted>...`

To use another disk, run `add-second-place <second-place> <source> <mount-point> <noted>...`, change
the drop-in, and prove the new copy. To change the recovery key, run
`change-recovery-key <recovery-public-key> <noted>...` and prove the new copy.

## The status

`piglor-provenance-keys status` also runs while the services run. It prints what the key file says,
if the service doesn't have it open, and what the running service last said of itself: whether its
start with the Gateway is finished, **why the last start was refused**, and the receipt to keep.

The daily check of the copy and every retry run only while the Gateway is connected.

`Trouble:` names what else went wrong since the last finished start, such as a missing credential, a
held key file or an answer that couldn't be sent. A connection that the Gateway just closes isn't
named. The next finished start clears it, unless that start has something to report itself. The
service also logs each reason: `journalctl -u piglor-inference`.

## When something goes wrong

| `Refused start:` says | What to do |
|---|---|
| `none`, and the start isn't finished | The Gateway isn't connected. Is it running, with the drop-in and `--require-local-erasure`? It tries again at most a minute apart |
| `the provenance key file is lost or old` | [Restore it](#a-restore), or [start again](#starting-again) |
| `the second place holds a copy that isn't ours to replace` | The key file is old, or another host wrote the copy: restore from that copy, or remove it |
| `the database is too old to know what to delete` | Put a newer database back. Nothing else clears this |
| `... handed-out provenance keys have no row` | Put the right database back, or run `confirm-database <database>`. It names a number; run it again with that number at the end to destroy those keys |
| `... active provenance keys are lost` | Put the right key file or database back, restore, or start again |
| `the database lacks the reason of a destruction` | Put another database back |

A copy that isn't ours can also turn up while the services run. Rooms with model residents then
close as well, and `status` shows `Copy that isn't ours:`. They stay closed if that disk is then
unplugged, and open again once a look finds a copy that the service may replace, or an empty marked
place. The service doesn't remember the copy across a new connection. After a restart with that
disk still unplugged, the second place only counts as away, so plug it in again and check `status`.

After an older database was put back, both key files are checked against it, each on its own.

### A restore

Switch the old host off for good, put the database back, stop both services and mount the second
place. Then, at a terminal:

```bash
piglor-provenance-keys restore <second-place> <checking-key> "<receipt>" <noted>...
```

Give `none` for the receipt if you have none. If the command names a loss that you have to agree to,
add the number, or `unreadable`, after the receipt. It asks for the recovery key last, without
showing it.

Afterwards the next start is refused, because every key of the copy counts as handed out. Run
`confirm-database`: a number of at most 48 is the keys that were made ahead of time. A higher one
means that the database lacks rooms. Then prove the copy again and change the recovery key, which
was typed on this host.

### Starting again

For keys that can't be restored. The records of a room whose key is lost can't be checked any more.

- `piglor-provenance-keys start-again <database> [<unknown-keys>]`, if the host's credential opens
  the key file.
- `piglor-provenance-keys start-again-without-old-file <database> [<recovery-public-key>]
  [unreadable]`, if there is no key file or nothing opens it.

The script then has the database record the lost keys. If that fails, the next start is refused for
lost keys; run `start-again`, which names them again. The copy at the second place is of the old key
file and isn't overwritten: remove it. After `start-again-without-old-file` with a backup, set the
place up again with `add-second-place`, as the command says. Then start both services, prove the new
copy, note the new receipt and back up the database.
