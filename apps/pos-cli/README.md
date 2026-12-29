# pos-cli

The `pos` program: command-line access to stores, Timelines, experiments, curated starter-world
templates, and the loopback server of the web client.

## Curated starter-world gallery

```bash
pos starter-worlds list [--json]
pos starter-worlds show <template-id>
pos starter-worlds verify <template-file>
pos starter-worlds bind <template-id> --session <session.json> --context <authoring-context.json> \
  [--actor <ulid>] [--consent <ulid>] [--world-body <ulid>] \
  [--require-export-consent] [--strict-single-consent]
```

`pos starter-worlds` operates offline with zero network calls and zero mutating Gateway HTTP calls.
Every bundled template carries explicit `starter-template` provenance and a canonical CBOR BLAKE3
`template_digest` verified over its `body`. `bind` resolves runtime placeholders strictly from
saved `GET /v1/session` and `GET /v1/authoring-context` snapshots and validates the resulting
`DraftBundleV1` against the closed Gateway v1 JSON Schemas before printing it for explicit review
and commit.

## The web client server

```bash
pos web <client-folder> [--port 8081] [--gateway 127.0.0.1:8080]
pos web check <client-folder> --setup <local-principal.toml>
pos web setup-files <client-folder> --out <directory>
```

`pos web` serves the client folder on `127.0.0.1` and `::1` and passes `/v1/*` and `/health` to
the Gateway, which must be on a loopback address. Open `http://localhost:8081/`; a page asked for
at a loopback address is sent on to that name.

A call passes with its method, target, headers and body unchanged apart from the headers of one
connection, and the answer is streamed back; if no more of it comes for 60 seconds, it is cut
off. No call is sent twice. The server answers for itself only when:

| Status | Meaning |
| --- | --- |
| `400`, `413` | The request has a repeated or forwarding header, a `Transfer-Encoding`, a `Connection` header naming more than `close` or `keep-alive`, a path that is not plain, or a body over 1 MiB |
| `403` | `Host`, `Origin` or `Sec-Fetch-Site` does not name this server's own page |
| `502` `urn:pigloros:web:v1:problem:gateway-not-reached` | The Gateway was not reached; nothing was sent |
| `504` `urn:pigloros:web:v1:problem:gateway-outcome-unknown` | Sent, no answer within 60 seconds or the connection broke; the outcome is unknown |

A request with an `Idempotency-Key` can be repeated after either.

Every `Transfer-Encoding` is refused, `chunked` included: send a body with a `Content-Length`.

### Client folder

`manifest.json` lists every file of the client. All of them are read and checked at start and
served from memory; a missing, extra, changed or linked file, or no `index.html`, stops the start.
The folder holds at most 256 files and 32 MiB, and no path under `v1/`, `health` or `authoring/`.
The server logs the manifest's BLAKE3 digest, to be compared with the published one.

```json
{
  "format_version": 1,
  "client_version": "1.0.0",
  "gateway_release": "0.1.0",
  "operations": ["session.read", "scenario-room.create"],
  "consents": [{ "purpose": "operation", "data_categories": ["scenario-room"] }],
  "files": [{ "path": "index.html", "size": 350, "blake3": "<64 hex digits>" }]
}
```

`pos web check` makes the same checks without serving, prints the Gateway release the client was
tested with and every permission or consent the client needs that the setup document does not
grant, and fails if there is one. It reads the setup document only if it is yours or root's and
nobody else has any permission on it (`chmod 600`), as it holds the person's id.

`pos web setup-files` writes, for a new host and with new ids, `local-principal.toml` (granting
what the manifest needs), `world-bodies.toml` and `person-id.txt`, readable by their owner only.
It replaces no file.

The folder in [`deploy/web/client`](../../deploy/web/client) is the web client: plain HTML, CSS
and JavaScript modules, with no build step and no outside code. It signs a person in with their
id, writes Scenario Rooms, Preferences and OptionSpecs, shows a Decision Preview with its factual
Timeline and a map of the three areas, proposes a simulated action, makes an export, takes back a
consent and asks for an erasure. Comparing Forks, evidence and Replay are not there yet, and the
areas show no value until Forks are compared.

- Only `gateway.js` calls the Gateway, and `viewport/` is the replaceable world stage.
- The browser keeps the list of what a person made and the requests whose outcome is not
  settled, and no answer of the Gateway. "Forget me" removes both.
- On a host put back to an older copy, which refuses the sign-in until an erasure is requested
  again, the client offers only that request and its status.
- After a change to a file there, run `python3 scripts/write_web_manifest.py`, which writes the
  digests into `manifest.json`.

## Installing on a hardened host

The web server is added to a host set up as in
[Installing on a host](../piglor-gateway/README.md#installing-on-a-host).
`scripts/package_web.py` assembles its package from a release build: `bin/pos`, the unit, the
client folder, an SBOM, the licence notices and `SHA256SUMS`. It goes beside the Gateway bundle.

1. Check the package with `sha256sum --check SHA256SUMS`.
2. As root, install `bin/pos` to `/usr/bin/pos`, `client/` to `/usr/share/pigloros-web/client`
   and `systemd/piglor-web.service` to `/etc/systemd/system/`. On an Air-Gapped host also install
   `systemd/piglor-web.service.d/air-gapped.conf`, so that the web server joins the
   [Air-Gapped Gateway](../piglor-gateway/README.md#reaching-an-air-gapped-gateway).
3. Run `pos web setup-files /usr/share/pigloros-web/client --out <new directory>` and give its two
   documents to the Gateway's [provisioning](../piglor-gateway/README.md#local-principal) units.
   A client that needs a consent has none until
   [resident keys are on](../piglor-gateway/README.md#switch-on-resident-keys) and a second
   provisioning run has recorded it.
4. `systemctl enable --now piglor-web.service`. It starts whenever the Gateway starts.
5. Compare the manifest digest in the unit's log with the published one.
