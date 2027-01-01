# piglor-inference

The host inference service. It holds the provenance keys of rooms with model residents in a key
file of its own, which the Gateway's user can't read. It calls no model yet.

```text
piglor-inference serve [--second-place <absolute directory>]
piglor-inference provenance-keys <command>
```

How to set the service up, and to back up, restore and mend its key file, is in
[the operator's guide](../../docs/provenance-keys-operator-guide.md).

The service runs on Linux as the user `pigloros-inference`, under its
[systemd unit](../../deploy/systemd/piglor-inference.service):

| What | Where |
| --- | --- |
| Key file | `/var/lib/pigloros-inference/provenance-keys.v1` |
| File key | the systemd credential `pigloros.provenance-keys`, 32 bytes |
| Socket | `/run/pigloros-inference/keys.sock`, for the group `pigloros-inference` |
| Status | `/run/pigloros-inference/keys.status.v1`, for the service's user |

The user `pigloros` has to be in `/etc/passwd`, because the service answers only processes of that
user. The Gateway asks and the service answers, one question at a time and one connection at a
time. The message layouts are in `pos_crypto::resident::channel`; none has a place for a key.

Install the [drop-in](../../deploy/systemd/drop-ins/inference-keys.conf) for the Gateway's unit
together with this service, and never without it. It adds the Gateway to the group
`pigloros-inference`, so that it can reach the socket:

```bash
install -d -o root -g root -m 0755 /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 deploy/systemd/drop-ins/inference-keys.conf \
  /etc/systemd/system/piglor-gateway.service.d/inference-keys.conf
systemctl daemon-reload
```

A Gateway that serves with `--require-local-erasure` connects, and tries again with pauses of 1 to
60 seconds while the service is away. Only rooms with model residents need it: everything else of
the Gateway starts and serves without it.

`provenance-keys <command>` works on the key file while the service and the Gateway are stopped; run
without a command it lists them. Each runs under a unit of its own, as the script
[piglor-provenance-keys.sh](../../deploy/systemd/piglor-provenance-keys.sh) starts it. This program
can't read the Gateway's database, so the script has `piglor-gateway provenance-keys` write what a
command needs, and hands it over. The exit codes are those of `piglor-gateway resident-keys`: `80`
for a refusal that changed nothing, `81` for an earlier run that was finished instead.

The second place is the directory that the sealed copy is written to. A drop-in that names one also
has to let the unit write there with `ReadWritePaths=`. It may not share a file system with the
root, the key file or the Gateway's state directory.
