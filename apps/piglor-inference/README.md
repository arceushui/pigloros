# piglor-inference

The host inference service. It holds the provenance keys of rooms with model residents in a key
file of its own, which the Gateway's user can't read. It calls no model yet, and the Gateway
doesn't connect to it yet.

```text
piglor-inference serve [--second-place <absolute directory>]
```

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

The second place is the directory that the sealed copy is written to. A drop-in that names one also
has to let the unit write there with `ReadWritePaths=`. It may not share a file system with the
root, the key file or the Gateway's state directory.
