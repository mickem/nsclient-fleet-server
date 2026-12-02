#!/usr/bin/env bash
# Install nsclient-fleet in a new LXC container on a Proxmox VE host, or update one.
# Run as root on the Proxmox host itself — not inside a container.
#
#   proxmox-lxc.sh                    create a container and install the server in it
#   proxmox-lxc.sh update <ctid>      replace the binary in a container this script made
#
# Nothing is asked interactively, so it can be piped straight from a release. Everything is
# set through environment variables, all optional:
#
#   CTID            container id                        default: next free id
#   CT_HOSTNAME     container hostname                  default: nsclient-fleet
#   CT_STORAGE      storage for the root disk           default: first active one that takes containers
#   CT_TEMPLATES    storage for the OS template         default: first active one that takes templates
#   CT_BRIDGE       network bridge                      default: vmbr0
#   CT_VLAN         VLAN tag                            default: none
#   CT_IP           dhcp, or an address in CIDR form    default: dhcp
#   CT_GATEWAY      gateway, with a static CT_IP        default: none
#   CT_CORES / CT_MEMORY (MiB) / CT_DISK (GiB)          default: 1 / 512 / 4
#   FLEET_VERSION   release tag, e.g. v0.1.7            default: latest
#   FLEET_HOST      the name or address agents and browsers will dial
#                                                       default: the container's IP address
#   FLEET_PORT      HTTPS port                          default: 9443
#   FLEET_ADMIN_EMAIL                                   default: admin@<CT_HOSTNAME>.local
#
# FLEET_HOST is the one worth setting. It ends up inside the certificate every agent pins,
# so changing it later means re-enrolling every host — and the default is whatever address
# DHCP handed out today.
#
# The binary and the unit file are downloaded on the Proxmox host, checked against the
# release's SHA256SUMS, and pushed into the container; the container itself never needs
# outbound network access. That check catches a corrupted download, not a compromised
# release: to verify the release, fetch this script and run `gh attestation verify` on it
# before executing it — docs/proxmox.md shows how.

set -euo pipefail

REPO=mickem/nsclient-fleet-server
INSTALL_DIR=/opt/nsclient-fleet
ENV_FILE=/etc/nsclient-fleet/env
UNIT=/etc/systemd/system/nsclient-fleet.service
# What `update` looks for before it touches a container, so a mistyped id cannot have a
# binary pushed into somebody else's container.
MARKER="$INSTALL_DIR/.proxmox-lxc"

info() { echo "==> $*"; }
warn() { echo "warning: $*" >&2; }
die() {
  echo "error: $*" >&2
  exit 1
}

in_ct() { pct exec "$CTID" -- "$@"; }

preflight() {
  [[ "$(id -u)" -eq 0 ]] || die "run as root on the Proxmox host"
  local tool
  for tool in pct pveam pvesm pvesh curl sha256sum openssl; do
    command -v "$tool" >/dev/null || die "'$tool' not found — this must run on a Proxmox VE host"
  done
  case "$(uname -m)" in
    x86_64) TARGET=x86_64-unknown-linux-musl ;;
    aarch64) TARGET=aarch64-unknown-linux-musl ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac
}

# Downloads the binary and the unit into $WORK and verifies both. Sets $BINARY.
fetch_release() {
  local base
  if [[ "${FLEET_VERSION:-latest}" == latest ]]; then
    base="https://github.com/$REPO/releases/latest/download"
  else
    base="https://github.com/$REPO/releases/download/$FLEET_VERSION"
  fi
  base="${RELEASE_BASE:-$base}"
  BINARY="nsclient-fleet-$TARGET"

  info "Downloading nsclient-fleet (${FLEET_VERSION:-latest}) from $base"
  local file
  for file in "$BINARY" nsclient-fleet.service SHA256SUMS; do
    curl -fsSL --retry 3 -o "$WORK/$file" "$base/$file" || die "could not download $base/$file"
  done
  # Both names must be listed: `sha256sum -c` on an empty list would pass.
  for file in "$BINARY" nsclient-fleet.service; do
    grep -q " $file\$" "$WORK/SHA256SUMS" || die "$file is not listed in SHA256SUMS"
  done
  (cd "$WORK" && grep -E " ($BINARY|nsclient-fleet\.service)\$" SHA256SUMS | sha256sum -c --quiet -) ||
    die "checksum mismatch — refusing to install"
}

first_storage() {
  pvesm status --content "$1" 2>/dev/null | awk 'NR > 1 && $3 == "active" { print $1; exit }'
}

# Finds the newest Debian 13 template, downloading it if the storage does not hold it yet.
# Sets $TEMPLATE to a volume id.
ensure_template() {
  local name
  name="$(pveam list "$CT_TEMPLATES" | awk '{ print $1 }' | grep -E 'debian-13-standard_.*\.tar\.' | sort -V | tail -n 1 || true)"
  if [[ -n "$name" ]]; then
    TEMPLATE="$name"
    return
  fi
  info "Downloading the Debian 13 template to $CT_TEMPLATES"
  pveam update >/dev/null || warn "could not refresh the template index; using the cached one"
  name="$(pveam available --section system | awk '{ print $2 }' | grep -E '^debian-13-standard_' | sort -V | tail -n 1 || true)"
  [[ -n "$name" ]] || die "no debian-13-standard template is available from pveam"
  pveam download "$CT_TEMPLATES" "$name" >/dev/null
  TEMPLATE="$CT_TEMPLATES:vztmpl/$name"
}

create_container() {
  local net="name=eth0,bridge=$CT_BRIDGE,ip=$CT_IP"
  [[ -n "${CT_GATEWAY:-}" ]] && net+=",gw=$CT_GATEWAY"
  [[ -n "${CT_VLAN:-}" ]] && net+=",tag=$CT_VLAN"

  info "Creating container $CTID ($CT_HOSTNAME) on $CT_STORAGE"
  # nesting=1 is what lets systemd inside an unprivileged container set up the namespaces
  # the service's sandboxing asks for.
  pct create "$CTID" "$TEMPLATE" \
    --hostname "$CT_HOSTNAME" \
    --ostype debian \
    --unprivileged 1 \
    --features nesting=1 \
    --cores "$CT_CORES" \
    --memory "$CT_MEMORY" \
    --swap 0 \
    --rootfs "$CT_STORAGE:$CT_DISK" \
    --net0 "$net" \
    --onboot 1 \
    --tags nsclient-fleet \
    --description "NSClient Fleet control plane — https://github.com/$REPO" >/dev/null
  CREATED=1
  pct start "$CTID"
}

# Prints the container's IPv4 address once it has one.
wait_for_ip() {
  local ip _
  for _ in $(seq 1 30); do
    ip="$(in_ct ip -4 -o addr show dev eth0 scope global 2>/dev/null | awk '{ split($4, a, "/"); print a[1]; exit }' || true)"
    if [[ -n "$ip" ]]; then
      echo "$ip"
      return
    fi
    sleep 2
  done
  return 1
}

push_binary() {
  pct push "$CTID" "$WORK/$BINARY" "$INSTALL_DIR/nsclient-fleet" --perms 755 --user 0 --group 0
}

# Starts the service and makes sure it stays up. The shipped unit is heavily sandboxed, and
# not every Proxmox configuration lets a container's systemd build that sandbox — the
# failure is systemd refusing to start the process at all (status 226/NAMESPACE and
# friends). When that happens, fall back to a drop-in that turns the namespace-based
# directives off: the container is the isolation boundary here anyway, and the service
# still runs as its own unprivileged user.
start_service() {
  in_ct systemctl daemon-reload
  in_ct systemctl enable -q nsclient-fleet
  if service_comes_up; then
    return
  fi
  warn "the service did not start with the full systemd sandbox; retrying with it relaxed"
  in_ct mkdir -p "$UNIT.d"
  cat >"$WORK/lxc.conf" <<'EOF'
# Written by proxmox-lxc.sh: this container's systemd could not set up the sandbox the
# shipped unit asks for. Delete this file and `systemctl daemon-reload` to try it again.
[Service]
PrivateTmp=no
PrivateDevices=no
ProtectSystem=full
ProtectHome=no
ProtectKernelTunables=no
ProtectKernelModules=no
ProtectKernelLogs=no
ProtectControlGroups=no
ProtectClock=no
ProtectHostname=no
ProtectProc=default
RestrictNamespaces=no
SystemCallFilter=
EOF
  pct push "$CTID" "$WORK/lxc.conf" "$UNIT.d/lxc.conf" --perms 644
  in_ct systemctl daemon-reload
  in_ct systemctl reset-failed nsclient-fleet || true
  if ! service_comes_up; then
    in_ct journalctl -u nsclient-fleet -n 30 --no-pager >&2 || true
    die "nsclient-fleet did not start in container $CTID — its log is above"
  fi
}

service_comes_up() {
  in_ct systemctl restart nsclient-fleet 2>/dev/null || return 1
  # A bad configuration exits a moment after exec, so "started" is not yet "running".
  sleep 3
  in_ct systemctl is-active -q nsclient-fleet
}

do_install() {
  CTID="${CTID:-$(pvesh get /cluster/nextid)}"
  CT_HOSTNAME="${CT_HOSTNAME:-nsclient-fleet}"
  CT_BRIDGE="${CT_BRIDGE:-vmbr0}"
  CT_IP="${CT_IP:-dhcp}"
  CT_CORES="${CT_CORES:-1}"
  CT_MEMORY="${CT_MEMORY:-512}"
  CT_DISK="${CT_DISK:-4}"
  FLEET_PORT="${FLEET_PORT:-9443}"
  FLEET_ADMIN_EMAIL="${FLEET_ADMIN_EMAIL:-admin@$CT_HOSTNAME.local}"
  CT_STORAGE="${CT_STORAGE:-$(first_storage rootdir)}"
  CT_TEMPLATES="${CT_TEMPLATES:-$(first_storage vztmpl)}"

  [[ "$CTID" =~ ^[0-9]+$ ]] || die "CTID must be a number, got '$CTID'"
  pct status "$CTID" >/dev/null 2>&1 && die "container $CTID already exists — to update it: $0 update $CTID"
  [[ -n "$CT_STORAGE" ]] || die "no active storage accepts containers; set CT_STORAGE"
  [[ -n "$CT_TEMPLATES" ]] || die "no active storage accepts templates; set CT_TEMPLATES"
  [[ "$CT_IP" == dhcp || "$CT_IP" == */* ]] || die "CT_IP must be 'dhcp' or CIDR, e.g. 192.168.1.50/24"

  fetch_release
  ensure_template
  create_container

  info "Waiting for the container's network"
  local ip
  ip="$(wait_for_ip)" || die "container $CTID got no IPv4 address on $CT_BRIDGE within 60s"
  local host="${FLEET_HOST:-$ip}"
  local base_url="https://$host:$FLEET_PORT"

  info "Installing nsclient-fleet"
  in_ct useradd --system --home-dir "$INSTALL_DIR" --no-create-home --shell /usr/sbin/nologin nsclient-fleet
  in_ct install -d -m 755 -o root -g root "$INSTALL_DIR"
  in_ct install -d -m 750 -o nsclient-fleet -g nsclient-fleet \
    "$INSTALL_DIR/data" "$INSTALL_DIR/data/bundles" "$INSTALL_DIR/data/acme"
  in_ct install -d -m 750 -o root -g nsclient-fleet /etc/nsclient-fleet
  push_binary
  pct push "$CTID" "$WORK/nsclient-fleet.service" "$UNIT" --perms 644
  local version
  version="$(in_ct "$INSTALL_DIR/nsclient-fleet" --version)"
  version="${version#nsclient-fleet }"

  # Generated here and shown once, at the end. Only the hash is stored in the container.
  local master_key password hash
  master_key="$(openssl rand -base64 32)"
  password="$(openssl rand -base64 18 | tr '+/' '-_')"
  hash="$(printf '%s' "$password" | in_ct "$INSTALL_DIR/nsclient-fleet" --hash-password 2>/dev/null)"
  # shellcheck disable=SC2016  # a literal prefix, not an expansion
  [[ "$hash" == '$argon2'* ]] || die "could not hash the administrator password"

  (
    umask 077
    cat >"$WORK/env" <<EOF
# Written by proxmox-lxc.sh. Reference: https://github.com/$REPO/blob/main/docs/deployment.md

# Encrypts every tenant CA and host override in the database. It cannot be recovered:
# keep a copy somewhere that is not this container or its backups.
MASTER_KEY=$master_key

# The address agents and browsers dial. It is inside the certificate agents pin, so
# changing it after hosts have enrolled means re-enrolling them.
BASE_URL=$base_url
LISTEN_HTTPS=0.0.0.0:$FLEET_PORT

# A certificate the server issues itself on first start.
TLS_SELF_SIGNED=true
COOKIE_SECURE=true

# Single-tenant: no signup, one administrator authenticated by password.
# New password: $INSTALL_DIR/nsclient-fleet --hash-password
ON_PREM=true
ON_PREM_ADMIN_EMAIL=$FLEET_ADMIN_EMAIL
ON_PREM_ADMIN_PASSWORD_HASH=$hash

DATABASE_PATH=$INSTALL_DIR/data/fleet.db
BUNDLE_DIR=$INSTALL_DIR/data/bundles
MTLS_STATE_DIR=$INSTALL_DIR/data
TLS_STATE_DIR=$INSTALL_DIR/data
EOF
  )
  pct push "$CTID" "$WORK/env" "$ENV_FILE" --perms 640
  in_ct chown root:nsclient-fleet "$ENV_FILE"
  in_ct touch "$MARKER"

  start_service
  CREATED=0

  cat <<EOF

NSClient Fleet $version is running in container $CTID.

  URL        $base_url
  Sign in    $FLEET_ADMIN_EMAIL
  Password   $password
  MASTER_KEY $master_key

Save the password and the MASTER_KEY now — neither is shown again. The MASTER_KEY encrypts
the database and cannot be recovered or reset; keep a copy outside this container and
outside its backups.

The certificate is self-signed, so the browser will warn until you trust it:
  https://github.com/$REPO/blob/main/docs/proxmox.md#after-the-install

  Configuration   pct exec $CTID -- nano $ENV_FILE
  Logs            pct exec $CTID -- journalctl -u nsclient-fleet -f

Agents verify that same certificate when they enroll, so until it is replaced with a
trusted one, copy it to each host and add --ca to the install command:
  pct pull $CTID $INSTALL_DIR/data/web-server.crt fleet-web.crt
  nscp enroll --server $base_url --token <token> --ca fleet-web.crt
EOF
  if [[ -z "${FLEET_HOST:-}" && "$CT_IP" == dhcp ]]; then
    cat <<EOF

Note: agents will be told to dial $ip, which came from DHCP. Reserve that address for the
container, or — before enrolling any host — set a DNS name in BASE_URL, delete
$INSTALL_DIR/data/mtls-server.* and web-server.*, and restart the service.
EOF
  fi
}

do_update() {
  CTID="${1:-${CTID:-}}"
  [[ "$CTID" =~ ^[0-9]+$ ]] || die "usage: $0 update <ctid>"
  [[ "$(pct status "$CTID" 2>/dev/null)" == "status: running" ]] || die "container $CTID is not running"
  in_ct test -f "$MARKER" || die "container $CTID was not installed by this script"

  fetch_release
  # The new binary is asked for its version inside the container, next to the old one, so
  # nothing downloaded is ever executed on the Proxmox host itself.
  local new="$INSTALL_DIR/nsclient-fleet.new" before after
  pct push "$CTID" "$WORK/$BINARY" "$new" --perms 755 --user 0 --group 0
  before="$(in_ct "$INSTALL_DIR/nsclient-fleet" --version)"
  after="$(in_ct "$new" --version)"
  if [[ "$before" == "$after" ]]; then
    in_ct rm -f "$new"
    info "Container $CTID already runs $before"
    return
  fi

  info "Updating container $CTID: $before -> $after"
  in_ct systemctl stop nsclient-fleet
  in_ct mv "$INSTALL_DIR/nsclient-fleet" "$INSTALL_DIR/nsclient-fleet.previous"
  in_ct mv "$new" "$INSTALL_DIR/nsclient-fleet"
  if ! service_comes_up; then
    warn "$after did not start; restoring $before"
    in_ct mv "$INSTALL_DIR/nsclient-fleet.previous" "$INSTALL_DIR/nsclient-fleet"
    in_ct systemctl restart nsclient-fleet || true
    in_ct journalctl -u nsclient-fleet -n 30 --no-pager >&2 || true
    die "update failed; container $CTID is back on $before"
  fi
  info "Container $CTID now runs $after"
}

cleanup() {
  local status=$?
  rm -rf "$WORK"
  if [[ "${CREATED:-0}" -eq 1 ]]; then
    echo >&2
    echo "The install did not finish. Container $CTID was created and is left in place for" >&2
    echo "inspection; remove it with:  pct destroy $CTID --force" >&2
  fi
  exit "$status"
}

# Everything runs from here, on the last line, so a download that was cut off half way
# through `curl | bash` executes nothing rather than half a script.
main() {
  preflight
  WORK="$(mktemp -d)"
  trap cleanup EXIT
  case "${1:-install}" in
    install) do_install ;;
    update) do_update "${2:-}" ;;
    *) die "usage: $0 [install | update <ctid>]" ;;
  esac
}

main "$@"
