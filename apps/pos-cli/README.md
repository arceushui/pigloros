# pos-cli

The `pos` program: command-line access to stores, Timelines and experiments, and the loopback
server of the web client.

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

The folder in [`deploy/web/client`](../../deploy/web/client) is a test page, not the web client.

## Installing on a hardened host

The web server is added to a host set up as in
[Installing on a host](../piglor-gateway/README.md#installing-on-a-host).
`scripts/package_web.py` assembles its package from a release build: `bin/pos`, the unit, the
client folder, the [desktop files](#desktop-browser-and-icon), an SBOM, the licence notices and
`SHA256SUMS`. It goes beside the Gateway bundle.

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

## Desktop, browser and icon

Each Gateway host gets a desktop, a browser that is not a snap package, and an icon, so the
person types no command. Do steps 1 and 2 while the host still has its network adapter. Run them
as root; `<user>` is the account the person signs in to the desktop with.

1. Add [Mozilla's package repository](https://support.mozilla.org/en-US/kb/install-firefox-linux)
   and prefer it, so that `firefox` is not Ubuntu's snap package:

   ```bash
   install -d -m 0755 /etc/apt/keyrings
   wget -qO /etc/apt/keyrings/packages.mozilla.org.asc https://packages.mozilla.org/apt/repo-signing-key.gpg
   gpg --show-keys --with-fingerprint /etc/apt/keyrings/packages.mozilla.org.asc
   echo "deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main" \
     > /etc/apt/sources.list.d/mozilla.list
   printf 'Package: *\nPin: origin packages.mozilla.org\nPin-Priority: 1000\n' \
     > /etc/apt/preferences.d/mozilla
   ```

   The fingerprint shown must be `35BA A0B3 3E9E B396 F59C  A838 C0BA 5CE6 DC63 15A3`.

2. Install the desktop and the browser. Then `snap list firefox` must find nothing, and
   `apt-cache policy firefox` must show `packages.mozilla.org`:

   ```bash
   apt-get update
   apt-get install --allow-downgrades ubuntu-desktop-minimal firefox acl
   ```

3. From the web package, on both hosts:

   ```bash
   install -D -m 0644 desktop/firefox-policies.json /etc/firefox/policies/policies.json
   ```

4. **Local host.** The icon opens the browser in the person's own session:

   ```bash
   install -o <user> -g <user> -m 0755 desktop/pigloros-local.desktop \
     /home/<user>/Desktop/pigloros.desktop
   ```

5. **Air-Gapped host.** The icon starts the browser inside the Gateway's network:

   ```bash
   useradd --system --user-group --no-create-home --shell /usr/sbin/nologin piglor-browser
   groupadd --system piglor-client
   usermod -a -G piglor-client <user>
   install -m 0644 systemd/piglor-browser@.service systemd/piglor-browser-open@.service \
     /etc/systemd/system/
   install -m 0755 desktop/piglor-open-client /usr/bin/
   install -m 0644 desktop/49-piglor-client.rules /etc/polkit-1/rules.d/
   install -o <user> -g <user> -m 0755 desktop/pigloros-air-gapped.desktop \
     /home/<user>/Desktop/pigloros.desktop
   systemctl daemon-reload
   ```

6. Sign in as `<user>`, right-click the icon and choose **Allow Launching**, once.

### The Air-Gapped client

The browser is a client that joins the Gateway's network with no capabilities. It runs as a user
of its own. Of the host's sockets it is given the Wayland compositor of the person's session and
no other, so it needs a Wayland session. What the person copies can be pasted into it. Its
profile and downloads are in `/var/lib/piglor-browser/<user id>`, which only root and the browser
read.

It closes when the Gateway stops. While the Gateway is stopped the icon does nothing; after a
start, the person opens the icon again. A restart of the Gateway restarts an open browser. A second
click while the browser is open does nothing.

To try the icon before there is a client, show the Gateway's own health answer: with
`systemctl edit piglor-browser@.service`, set
`Environment=PIGLOR_CLIENT_URL=http://127.0.0.1:8080/health` under `[Service]`.
