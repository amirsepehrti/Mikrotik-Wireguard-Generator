# WireGuard ⇄ MikroTik Config Generator

A single‑page, **100% client‑side** tool that generates WireGuard **client configs**
(`.conf` + QR code) and the matching **MikroTik RouterOS v7** setup — either as a
paste‑ready script, ready‑to‑run `curl` commands, or a best‑effort direct push.

No backend, no build step. Open the HTML and it works. All key generation happens
locally in your browser — nothing is uploaded anywhere.

> Inspired by [markeclaudio/mikrotik-wireguard-config-generator](https://github.com/markeclaudio/mikrotik-wireguard-config-generator),
> rebuilt from scratch with the bugs fixed (see below).

---

## Features

- 🔑 **Curve25519 keys in the browser** (private / public / preshared) using the official WireGuard JS implementation.
- 🌐 **Proper addressing** — any IPv4 subnet/CIDR, validated; server IP, first client IP and client count all checked to fit the subnet.
- 📱 **QR code + `.conf` download** per client, plus **Download all** as a `.zip` (configs + `mikrotik-setup.rsc` + `auto-add-curl.sh`).
- ⚡ **Direct apply (new)** — a small local agent (`agent/`, Python, stdlib‑only for REST) connects to the
  router over **HTTPS REST API** or **SSH** and applies everything for you: connection test, **dry‑run diff**,
  **backup on the router**, idempotent apply, **automatic rollback** if a step fails. No import, no copy/paste.
- 🪛 **Other ways to deploy to MikroTik:**
  1. **RouterOS script** — paste into Winbox › New Terminal.
  2. **Auto add (`curl` / `.ps1`)** — give it the router user/pass and run the generated REST‑API commands.
  3. **Push (advanced)** — best‑effort `fetch()` from the browser (see caveats).
- 📡 **Router status (read-only)** — through the agent, shows the WireGuard interfaces and peers that are on the
  router now: online / idle / never, last handshake, endpoint, rx/tx, whether the firewall really lets UDP in, and the
  next free client IP. **➕ Add clients to this server** fills the generator from it (no IP or key collisions).
- 🧠 **Existing server mode** — paste only the server public key to add peers to a router that already has WireGuard.
- 🌍 **Split / full tunnel** with automatic NAT + forward rules for full tunnel.
- 🇮🇷 / 🇬🇧 **Bilingual UI** (English / فارسی, RTL aware), dark theme, mobile friendly, subtle animations
  (switched off when the OS asks for reduced motion).
- 🖍 **Readable output** — scripts and configs are syntax-highlighted and wrap instead of scrolling; long scripts fold
  behind **Show all**; click a QR to enlarge it; **🙈 Hide keys** blurs private keys, preshared keys and QR codes
  (for screen sharing).
- 📦 **Offline‑friendly** — `qrcode-generator` and `JSZip` are bundled locally in `vendor/`.

---

## Run it

### Locally
Just open `index.html` in a browser — that's it. (For the clipboard API and
`fetch` push to behave best, you can also serve it:)

```bash
# any static server, e.g.
python -m http.server 8080
# then open http://localhost:8080
```

### GitHub Pages
1. Push this folder to a repo.
2. **Settings → Pages → Build and deployment → Deploy from a branch**, pick `main` / root.
3. Open `https://<user>.github.io/<repo>/`.

A `.nojekyll` file is included so all assets are served as‑is.

---

## Direct apply with the local agent

Browsers cannot open SSH, and they block direct REST calls to the router (no CORS headers,
self‑signed TLS, mixed content). The agent solves that: it serves this same UI on
`http://127.0.0.1:8765` and talks to the router itself.

```
Browser (this UI) ──same origin──▶ mtagent (127.0.0.1:8765) ──HTTPS REST / SSH──▶ MikroTik
```

### Run it
Requirements: Python ≥ 3.10 (tested on 3.10 and 3.13). REST needs nothing else; SSH needs `paramiko`.

```bash
cd agent
python3 -m mtagent            # → open http://127.0.0.1:8765
```

```bash
pip install -r agent/requirements.txt   # optional: only for the SSH transport
```

In the UI: **Deploy to MikroTik › ⚡ Direct apply (agent)** → fill in router address/user/password →
**Test connection** → **Preview changes** → **Apply to router**.

### What "apply" does
1. Re‑reads the router and builds a plan: `create` / `update` / `unchanged` / `conflict`.
2. **Refuses to change anything if there is any conflict**, for example:
   - an interface with the same name already exists with a different key or port (a live interface is never modified);
   - the tunnel address is already on another interface;
   - a client IP is already used by a different peer;
   - in *existing server* mode, the interface is missing or its public key differs from the one in the settings.
3. Saves a backup on the router (`/system backup save name=wg-agent-<timestamp>`, plus an `/export` `.rsc` when
   the router allows it).
4. Applies the changes in order. `accept` rules are placed **above the first drop/reject rule** of their chain
   (you can switch this off). Peers are matched by public key, so re‑running only adds the new clients.
5. If any step fails, every change made in this run is undone (removed / restored), in reverse order.

Nothing is ever deleted that the agent did not create in the same run.

**Adding clients later.** Client keys live only in the browser session, and only the server keys are saved in a
profile. In the same session, just raise *# of clients*, then Preview and Apply: existing peers stay unchanged and
only the new ones are created. **Do not press ⚡ Generate**, because it creates new keys for every client.
In a later session, switch to *existing server* mode, set *First client IP* to the next free address and
*# of clients* to how many you want to add. If a new key would reuse an address of an existing peer, the plan
shows a conflict and nothing is changed.

### Router status (read-only)
The **📡 Router status** tab reads the router through the agent and changes nothing. It uses the same router
credentials and transport (REST or SSH) as the agent tab.

For each WireGuard interface it shows:
- port, MTU, addresses, running/disabled, and the public key (with Copy);
- **firewall check**: whether an input `accept` rule for its UDP port exists, and whether a blanket drop such as
  defconf *drop all not coming from LAN* comes **before** it (then clients from the internet cannot connect);
- every peer: comment, allowed address, current endpoint, last handshake, rx/tx, preshared key yes/no;
  🟢 *online* = handshake in the last 3 minutes, 🔵 *idle*, ⚪ *never connected*, 🔴 *disabled*;
- the next free client IP after the highest peer address.

Private keys and preshared keys are **never** sent to the browser (only "has a preshared key"). If the router has
`/ip cloud` DDNS on, its name is offered as the endpoint.

**➕ Add clients to this server** fills in interface, port, MTU, subnet, server IP and the first free client IP, switches
to *existing server* mode with the router's public key, and makes **new** client keys (numbered after the existing
peers). Then set *# of clients* and use Preview → Apply in the agent tab: only the new peers are created.

Auto-refresh (every 10 s) runs only while the tab is visible and stops at the first error, so a wrong password is
not retried.

### Docker / Proxmox
The image (`Dockerfile`) contains the UI and the agent with SSH support. It runs as a non-root user (uid 10001) on
a read-only filesystem with no capabilities, and it stores nothing: no state, no credentials.

**Where to run it on Proxmox.** A small VM with Docker is the setup Proxmox itself recommends. Docker inside an LXC
also works, but the container needs nesting (and `keyctl` when it is unprivileged). On the Proxmox host:

```bash
pct set <CTID> --features nesting=1,keyctl=1 && pct reboot <CTID>
```

Inside the VM or LXC, install Docker Engine and the compose plugin
([docs.docker.com/engine/install](https://docs.docker.com/engine/install/)), then:

```bash
git clone https://github.com/amirsepehrti/Mikrotik-Wireguard-Generator.git && cd Mikrotik-Wireguard-Generator && docker compose up -d --build
```

```bash
docker compose ps && curl -s http://127.0.0.1:8765/api/health
```

**Access option A (default, recommended).** `docker-compose.yml` publishes the port on `127.0.0.1` only. Reach it
from your PC with an SSH tunnel, then open `http://127.0.0.1:8765`:

```bash
ssh -N -L 8765:127.0.0.1:8765 <USER>@<DOCKER_HOST_IP>
```

**Access option B (LAN, HTTPS).** Use this when you want to open the UI directly by the VM or LXC address.
Create a certificate for that address and make the key readable by the container user:

```bash
mkdir -p tls && openssl req -x509 -newkey rsa:3072 -nodes -days 825 -keyout tls/key.pem -out tls/cert.pem -subj "/CN=mtagent" -addext "subjectAltName=IP:<DOCKER_HOST_IP>" && sudo chown 10001:10001 tls/key.pem && chmod 600 tls/key.pem
```

Then edit `docker-compose.yml`:
- set `ports` to `"<DOCKER_HOST_IP>:8765:8765"`;
- set `MTAGENT_ALLOW_HOSTS: "<DOCKER_HOST_IP>"`;
- uncomment `MTAGENT_TLS_CERT`, `MTAGENT_TLS_KEY` and the `./tls:/tls:ro` volume.

Run `docker compose up -d` and open `https://<DOCKER_HOST_IP>:8765`. Limit the port to your admin subnet with the
Proxmox firewall. Anyone who can reach the agent can use it to talk to routers, although they still need the router
password.

**Router side.** The router sees connections from the Docker host's IP (NAT). Include that IP in the
`address=` of `/ip service` (`www-ssl` / `ssh`) and of the `wg-agent` user.

**Update / rollback.** The container is stateless, so updating is a rebuild:

```bash
git pull && docker compose up -d --build
```

To roll back, check out the previous commit and run the same command. To stop it, run `docker compose down`.

| Variable | Default (image) | Meaning |
|---|---|---|
| `MTAGENT_HOST` | `0.0.0.0` | listen address inside the container |
| `MTAGENT_PORT` | `8765` | listen port |
| `MTAGENT_ALLOW_HOSTS` | – | extra host names/IPs the browser may use (comma separated) |
| `MTAGENT_TLS_CERT` / `MTAGENT_TLS_KEY` | – | PEM files: serve HTTPS (TLS ≥ 1.2) |

The same options exist as `serve` flags: `--host`, `--port`, `--allow-host`, `--tls-cert`, `--tls-key`.
The Host check uses only the name, so a different published port (`-p 9000:8765`) works as is.

### Router preparation (RouterOS v7)
REST over HTTPS needs a certificate on `www-ssl`. Replace the `<…>` placeholders:

```
/certificate add name=wg-agent-ca common-name=wg-agent-ca key-usage=key-cert-sign,crl-sign
/certificate sign wg-agent-ca
/certificate add name=wg-agent-https common-name=<ROUTER_IP> subject-alt-name=IP:<ROUTER_IP>
/certificate sign wg-agent-https ca=wg-agent-ca
/ip service set www-ssl certificate=wg-agent-https disabled=no address=<ADMIN_SUBNET>
```

On RouterOS 7.24 the `address=` value is shown as `available-from` in `/ip service print`.

For SSH, the `ssh` service must be enabled (`/ip service print`). The SSH transport reads with `:serialize`,
so it needs RouterOS **7.13+**. Use REST on older v7 releases.

Use a dedicated user instead of `admin`. This policy set was verified on RouterOS **7.24.8** (CHR) with a
freshly created user, for the whole flow (test, plan, apply, backup, export, re‑plan) over both HTTPS REST and SSH:

```
/user group add name=wg-agent policy=read,write,api,rest-api,ssh,test,policy,ftp
/user add name=wg-agent group=wg-agent password="<STRONG_PASSWORD>" address=<ADMIN_SUBNET>
```

| Policy | Needed for |
|---|---|
| `read`, `write` | reading and changing the configuration |
| `api` + `rest-api` | REST transport (without `api`, REST answers `not allowed`) |
| `ssh` | SSH transport |
| `test` + `policy` | `/system backup save` (without them: `not enough permissions`) |
| `ftp` | `/export file=…` (optional: if it is missing, the export is skipped with a warning) |

`sensitive` is **not** needed. Without it, RouterOS shows keys as `*****`, so the agent compares the interface by its
public key, which it derives from the private key itself, and leaves masked preshared keys out of the comparison.
Drop `ssh` if you only use REST, or `api,rest-api` if you only use SSH. If you untick the backup option, the user only
needs `read,write` plus the transport policies.

> RouterOS caches a user's permissions. After editing a group's policies, re‑assign the user to the group, or
> create the user again, before you test.

**Pin the router identity.** **Test connection** prints the TLS sha256 (or SSH host key) fingerprint.
Paste it into *Pinned fingerprint*, and from then on the agent refuses to talk to anything else
(protection against MITM on the self‑signed certificate).

### Headless / automation (CLI)
**⬇ Spec for CLI (.json)** downloads the desired state. It contains the server private key and preshared keys,
so keep it secret. The password is taken from `$MT_PASSWORD` or a prompt, never from the command line.

```bash
cd agent && python3 -m mtagent test --host <ROUTER_IP> --user wg-agent
```

```bash
cd agent && python3 -m mtagent plan --spec /path/to/mikrotik-agent-spec.json
```

```bash
cd agent && python3 -m mtagent apply --spec /path/to/mikrotik-agent-spec.json
```

```bash
cd agent && python3 -m mtagent fingerprint --host <ROUTER_IP>
```

Read-only status of the router's WireGuard (add `--json` for scripts and monitoring):

```bash
cd agent && python3 -m mtagent wireguard --host <ROUTER_IP> --user wg-agent
```

Exit codes: `plan` returns 1 if there are conflicts; `apply` returns 2 if it failed (after rollback).

### Verify on the router

```
/interface wireguard print
/interface wireguard peers print where interface=wg0
/ip firewall filter print where comment~"WireGuard"
/file print where name~"wg-agent"
```

### Manual rollback
Every apply that changes something leaves `wg-agent-<timestamp>.backup` on the router. Restoring it
**reboots the router** and restores the *whole* configuration:

```
/system backup load name=wg-agent-<timestamp>.backup
```

To remove only the clients the agent added, filter by their comment, for example
`/interface wireguard peers remove [find comment~"^wire-"]`. Run it with `print` first to see what matches.

### Agent security model
- Listens on `127.0.0.1` only by default. Listening elsewhere without TLS prints a warning, because the router
  password would travel in plain HTTP. Use `--tls-cert/--tls-key` or an SSH tunnel (`ssh -L 8765:127.0.0.1:8765 <host>`).
  When you reach it by another name, also pass `--allow-host <name>` (otherwise the Host check answers 421).
- Rejects requests with a foreign `Host` header (DNS rebinding) or a foreign `Origin`. Every API call needs the
  `X-MTAgent` header, so other web sites cannot trigger it (CSRF). It never answers CORS pre‑flights.
- Serves only `index.html`, `assets/` and `vendor/`. Router passwords exist only for the duration of one request
  and are never logged or written to disk. The UI never stores the password.

### Tests

Verified against a real **RouterOS 7.24.8 CHR** (lab, Dec 2026), over HTTP REST, HTTPS REST with a pinned
self‑signed certificate, and SSH. Covered: plan, apply, idempotent re‑plan, rule placement before the first drop,
rollback on a router‑side error (the router ended byte‑identical to the snapshot taken before), conflict detection,
`existing server` mode, the policy table above, and the browser flow through the agent. Not tested: hardware
routers, RouterOS releases other than 7.24.8, IPv6 tunnel addressing.

Offline tests:

```bash
pip install pytest paramiko && python3 -m pytest agent/tests -q
```

The tests run the planner against an in‑memory RouterOS imitation over both transports (REST server + SSH
CLI emulator): idempotency, conflicts, rule ordering, rollback, TLS pinning and the HTTP API's
CSRF/rebinding guards.

---

## Deploying to MikroTik (without the agent)

### RouterOS REST API (for the `curl` / push methods)
RouterOS v7 only. Enable the web service on the router first:

```
/ip service set www-ssl disabled=no   # https  (recommended)
# or
/ip service set www disabled=no       # http
```

### About the in‑browser "Push" tab
Calling the router directly from a web page is usually blocked by the browser:

- **Mixed content** — an `https://` page (e.g. GitHub Pages) cannot call an `http://` router.
- **CORS** — RouterOS does not send `Access-Control-Allow-Origin` headers, so the browser rejects the response.
- **Self‑signed TLS** — the router's default certificate isn't trusted.

So push is *best‑effort* and mostly useful behind a reverse proxy that adds CORS headers.
**The reliable "automatic" path is the `curl` tab** (or pasting the RouterOS script) —
you supply the credentials once and everything is created for you.

---

## What was fixed vs. the original

| Issue in the original | Fix here |
|---|---|
| `endpoint-address` set to the client's own tunnel IP on each peer (wrong for roaming clients) | Peers are added **without** `endpoint-address`/port. |
| No automatic add to the router | Generated `curl` REST commands + best‑effort browser push. |
| Everything loaded from CDNs (Vue 2 EOL, qrcode, jszip, file‑saver) — breaks offline | Vanilla JS, libraries **bundled locally**. |
| `downloadqrcodes` did string concatenation instead of addition (broken loop) | Rewritten; numeric handling throughout. |
| Hard‑coded `/24`, `.1`, single 3‑octet network, no validation | Full CIDR support with validation. |
| New server keypair on every reload; couldn't target an existing server | Persistent server keys + **existing server** mode. |
| Hard‑coded MTU / keepalive / no PSK toggle / no NAT for full tunnel | All configurable; NAT + forward auto‑added for full tunnel. |
| `<table>` layout, not responsive | Responsive dark UI, mobile friendly, EN/FA. |

---

## Releases
Releases are created automatically by `.github/workflows/release.yml` when a SemVer tag is pushed.
The tag must point to a commit on `main`:

```bash
git checkout main && git pull --ff-only && git tag -a v1.2.0 -m "v1.2.0" && git push origin v1.2.0
```

What the workflow does:
1. Runs the agent tests. If they fail, no release is created.
2. Checks the tag:
   - It must look like `vX.Y.Z` or `vX.Y.Z-rc.1`.
   - It must point to a commit on `main`.
   - If it differs from `__version__` in `agent/mtagent/__init__.py`, the workflow only warns.
3. Creates the release:
   - Release notes come from `.github/release-notes/<tag>.md`. Without that file they are generated automatically.
   - A tag with a `-suffix` is published as a pre-release.
   - Attached files: `mikrotik-wireguard-generator-web-<tag>.zip` (the static web app) and `SHA256SUMS`.
   - An existing release for the tag is never changed.

To redo a failed run, delete the tag and push it again:

```bash
git push --delete origin v1.2.0 && git tag -d v1.2.0
```

## Project layout

```
Dockerfile, docker-compose.yml   # container image + hardened compose file
.github/workflows/release.yml    # tag vX.Y.Z -> tests -> GitHub Release (notes in .github/release-notes/)
agent/
  mtagent/            # local agent: server.py (UI + API), planner.py (diff/apply/rollback),
                      # transport_rest.py, transport_ssh.py, __main__.py (CLI)
  tests/              # pytest + fake RouterOS
index.html
assets/
  css/styles.css
  js/app.js          # app logic (vanilla)
  js/iputils.js      # IPv4/CIDR helpers (MIT)
  js/wireguard.js    # Curve25519 key gen (WireGuard, GPL-2.0)
  js/i18n.js         # EN/FA strings
vendor/
  qrcode-generator.js # MIT
  jszip.min.js        # MIT
```

## Licensing note
`assets/js/wireguard.js` is the official WireGuard browser key generator and is
**GPL‑2.0** (header preserved). The rest of the project is MIT. If GPL is a problem
for you, swap that one file for a permissive X25519 implementation.

## Security
- Treat generated `.conf` files and QR codes as secrets — they contain private keys.
- Prefer the preshared‑key option for post‑quantum‑ish resistance.
- The server private key only appears when you let the tool generate it; in *existing* mode it never touches the browser.
- The agent spec JSON and the `.zip` contain private keys. Store them like secrets.
