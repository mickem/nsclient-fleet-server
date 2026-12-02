# Installing nsclient-fleet on Proxmox VE

One command on a Proxmox VE host creates an unprivileged Debian 13 LXC container and
installs the server in it: the same static binary, systemd unit and layout as
[linux-install.md](linux-install.md), single-tenant, with a self-signed certificate.

```bash
curl -fsSL https://github.com/mickem/nsclient-fleet-server/releases/latest/download/proxmox-lxc.sh | bash
```

Run it as root in the Proxmox host's shell — the node's **Shell** in the web UI, or over
SSH — not inside a container. It asks nothing, takes under a minute, and ends by printing
the URL, the administrator's email, a generated password and the `MASTER_KEY`.

<!-- @formatter:off -->
> **Save the password and the `MASTER_KEY` when they are printed.** Neither is shown
> again. Only the password's hash is stored, and the `MASTER_KEY` — which encrypts every
> tenant CA and host override in the database — cannot be recovered or reset. Keep a copy
> outside the container and outside its backups.
<!-- @formatter:on -->

## Verify first, then run

The one-liner runs whatever that URL serves, as root, on your hypervisor. To check what you
are about to run, download it, pin a version and verify it came out of this repository's
release workflow:

```bash
VERSION=v0.1.8        # any release after v0.1.7, the last one without this script
BASE=https://github.com/mickem/nsclient-fleet-server/releases/download/$VERSION

curl -fsSLO "$BASE/proxmox-lxc.sh"
curl -fsSLO "$BASE/SHA256SUMS"
grep ' proxmox-lxc.sh$' SHA256SUMS | sha256sum -c -
gh attestation verify proxmox-lxc.sh --repo mickem/nsclient-fleet-server   # where gh is installed

less proxmox-lxc.sh
FLEET_VERSION=$VERSION bash proxmox-lxc.sh
```

The script itself downloads the binary and the unit file on the Proxmox host, checks both
against the release's `SHA256SUMS`, and pushes them into the container, so the container
needs no outbound network access. Nothing downloaded is executed on the host.

## Options

Everything is an environment variable, set in front of `bash`:

```bash
curl -fsSL https://github.com/mickem/nsclient-fleet-server/releases/latest/download/proxmox-lxc.sh |
  FLEET_HOST=fleet.example.internal CT_IP=192.168.1.50/24 CT_GATEWAY=192.168.1.1 bash
```

| Variable | Default | |
| -------- | ------- | --- |
| `FLEET_HOST` | the container's IP address | The name or address agents and browsers dial |
| `FLEET_PORT` | `9443` | HTTPS port, shared by the UI and agent mTLS |
| `FLEET_ADMIN_EMAIL` | `admin@<CT_HOSTNAME>.local` | The administrator's sign-in name |
| `FLEET_VERSION` | `latest` | A release tag, e.g. `v0.1.8` |
| `CTID` | next free id | Container id |
| `CT_HOSTNAME` | `nsclient-fleet` | Container hostname |
| `CT_STORAGE` | first active storage that takes containers | Storage for the root disk |
| `CT_TEMPLATES` | first active storage that takes templates | Storage for the Debian template |
| `CT_BRIDGE` | `vmbr0` | Network bridge |
| `CT_VLAN` | none | VLAN tag |
| `CT_IP` | `dhcp` | `dhcp`, or an address in CIDR form |
| `CT_GATEWAY` | none | Gateway, with a static `CT_IP` |
| `CT_CORES` / `CT_MEMORY` / `CT_DISK` | `1` / `512` MiB / `4` GiB | Container size |

<!-- @formatter:off -->
> **Set `FLEET_HOST`.** It becomes `BASE_URL`, which is the address in the install command
> handed to each new host and the name inside the certificate agents pin — changing it
> after hosts have enrolled means re-enrolling every one of them. Left unset it is whatever
> address DHCP handed the container today. Use a DNS name you control, or a static `CT_IP`.
<!-- @formatter:on -->

## After the install

Open the printed URL and sign in. The browser warns about the certificate until you trust
it — [Step 6 of the Linux guide](linux-install.md#step-6--make-the-certificate-trusted)
covers that, and everything else there from Step 6 on applies unchanged. Inside the
container the layout is the one that guide describes:

```bash
pct enter <ctid>                                   # a root shell in the container
pct exec <ctid> -- nano /etc/nsclient-fleet/env    # configuration; restart the service after
pct exec <ctid> -- journalctl -u nsclient-fleet -f # logs
```

### Enrolling the first host

**Hosts → Add host** returns an `nscp enroll` command. Run as it is, against the
self-signed certificate, it fails with `certificate verify failed`: the agent checks the
server's web certificate at enrollment, against the host's own CA bundle. Until you have
replaced the certificate with one your machines trust, hand the agent the certificate
itself. On the Proxmox host:

```bash
pct pull <ctid> /opt/nsclient-fleet/data/web-server.crt fleet-web.crt
```

Copy `fleet-web.crt` to the machine you are enrolling and add `--ca`:

```
nscp enroll --server https://<FLEET_HOST>:9443 --token <bootstrap-token> --ca fleet-web.crt
```

This is only needed at enrollment — afterwards the agent pins the server's mTLS
certificate and does not consult a CA bundle again.

The service runs as the unprivileged `nsclient-fleet` user under the hardened unit shipped
with each release. If the container's systemd cannot build that sandbox, the script says so
and installs a drop-in, `/etc/systemd/system/nsclient-fleet.service.d/lxc.conf`, that turns
the namespace-based directives off; the container remains the isolation boundary.

## Updating

```bash
curl -fsSL https://github.com/mickem/nsclient-fleet-server/releases/latest/download/proxmox-lxc.sh |
  bash -s -- update <ctid>
```

That downloads and verifies the release (`FLEET_VERSION` pins one), swaps the binary and
restarts the service. If the new version does not come up, the previous binary is put back.
It only touches a container this script installed. The configuration and the data under
`/opt/nsclient-fleet/data` are left alone — but take a backup or snapshot first all the
same: [deployment.md](deployment.md) covers what a backup must and must not contain.

## Removing

```bash
pct destroy <ctid> --force
```

This deletes the database and the certificate agents pin along with the container.
