#!/usr/bin/env bash
# Checkout Doorman — idempotent VPS provisioning (Ubuntu LTS, run as root).
#
#   sudo bash deploy/provision-vps.sh        (or: deploy/remote-apply.sh from a workstation)
#
# Sets up: 2 GB swap, kernel/network tuning, SSH hardening, ufw, fail2ban,
# unattended security updates, PostgreSQL 17 (PGDG) with WAL archiving and
# daily encrypted backups, Node.js 22 LTS, Go, the `doorman` system user,
# its directories and its databases. Safe to re-run at any time: every step
# checks current state first and secrets are generated only when absent.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

PG_VERSION=17
PG_CLUSTER=main
PG_PORT=5432
PG_UNIT="postgresql@${PG_VERSION}-${PG_CLUSTER}.service"
PG_CONF_DIR="/etc/postgresql/${PG_VERSION}/${PG_CLUSTER}"
PGDG_KEY_URL=https://www.postgresql.org/media/keys/ACCC4CF8.asc
PGDG_KEY_FINGERPRINT=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
PGDG_KEYRING=/usr/share/keyrings/postgresql-pgdg.gpg

NODE_MAJOR=22
NODE_DIST_URL="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
GO_MIN_MINOR=24

SWAPFILE=/swapfile
SWAP_MIB=2048

APP_USER=doorman
APP_DIR=/opt/checkout-doorman
STATE_DIR=/var/lib/doorman
ETC_DIR=/etc/doorman
LOG_DIR=/var/log/doorman
DB_ENV="$ETC_DIR/db.env"
BACKUP_ENV="$ETC_DIR/backup.env"
AGE_KEY="$ETC_DIR/backup-age.key"
AGE_PUB="$ETC_DIR/backup-age.pub"

BASE_PACKAGES=(
  ca-certificates curl gnupg lsb-release ufw fail2ban unattended-upgrades
  build-essential libpcap-dev zstd age jq rsync git xz-utils
)

export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=a
APT=(apt-get -y -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold)

log() { printf '\n==> %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# write_if_changed <path> <mode> : installs stdin as <path> (root:root).
# Returns 0 when the file was created or modified, 1 when already identical.
write_if_changed() {
  local path=$1 mode=$2 tmp
  tmp=$(mktemp)
  cat > "$tmp"
  if [[ -f $path ]] && cmp -s -- "$tmp" "$path"; then
    rm -f -- "$tmp"
    chmod "$mode" -- "$path"
    return 1
  fi
  install -o root -g root -m "$mode" -- "$tmp" "$path"
  rm -f -- "$tmp"
  return 0
}

pg_sql() { # pg_sql <database> <sql> : runs as the postgres superuser over the local socket
  runuser -u postgres -- psql -X -At -v ON_ERROR_STOP=1 -p "$PG_PORT" -d "$1" -c "$2"
}

preflight() {
  [[ $(id -u) -eq 0 ]] || die "must run as root"
  [[ -r /etc/os-release ]] || die "/etc/os-release not found"
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ ${ID:-} == ubuntu ]] || die "this script targets Ubuntu (found: ${ID:-unknown})"
  [[ $(dpkg --print-architecture) == amd64 ]] || die "this script targets amd64"
  local f
  for f in postgresql-doorman.conf doorman-wal-archive.sh doorman-backup.sh doorman-offsite.sh \
           systemd/doorman-backup.service systemd/doorman-backup.timer \
           systemd/doorman-ip-update.service systemd/doorman-ip-update.timer; do
    [[ -r $SCRIPT_DIR/$f ]] || die "missing $SCRIPT_DIR/$f (upload the whole deploy/ directory)"
  done
  cd /
}

setup_swap() {
  log "Swap: ${SWAP_MIB} MiB at $SWAPFILE"
  if swapon --show=NAME --noheadings | grep -qx -- "$SWAPFILE"; then
    info "already active"
  else
    local want=$(( SWAP_MIB * 1024 * 1024 ))
    if [[ ! -f $SWAPFILE || $(stat -c %s -- "$SWAPFILE") -ne $want ]]; then
      (umask 077 && dd if=/dev/zero of="$SWAPFILE" bs=1M count="$SWAP_MIB" status=none)
    fi
    chmod 0600 -- "$SWAPFILE"
    mkswap "$SWAPFILE" >/dev/null
    swapon "$SWAPFILE"
    info "created and enabled"
  fi
  chmod 0600 -- "$SWAPFILE"
  if ! grep -qE "^${SWAPFILE}[[:space:]]" /etc/fstab; then
    echo "$SWAPFILE none swap sw 0 0" >> /etc/fstab
    info "added /etc/fstab entry"
  fi
}

setup_sysctl() {
  log "Kernel and network tuning"
  # bbr and fq are modules on stock kernels; load them now and on every boot.
  write_if_changed /etc/modules-load.d/doorman.conf 0644 <<'EOF' || true
tcp_bbr
sch_fq
EOF
  modprobe tcp_bbr 2>/dev/null || info "note: could not load tcp_bbr"
  modprobe sch_fq 2>/dev/null || info "note: could not load sch_fq"

  write_if_changed /etc/sysctl.d/99-doorman.conf 0644 <<'EOF' || true
# Checkout Doorman — managed by deploy/provision-vps.sh
vm.swappiness = 10
vm.vfs_cache_pressure = 50
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 8192
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 60
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  sysctl --system >/dev/null
  [[ $(sysctl -n net.ipv4.tcp_congestion_control) == bbr ]] || die "tcp_congestion_control is not bbr"
  [[ $(sysctl -n net.core.default_qdisc) == fq ]] || die "default_qdisc is not fq"
  [[ $(sysctl -n vm.swappiness) == 10 ]] || die "vm.swappiness is not 10"
  info "applied /etc/sysctl.d/99-doorman.conf"
}

install_base_packages() {
  log "Base packages"
  "${APT[@]}" update
  "${APT[@]}" install "${BASE_PACKAGES[@]}"
}

harden_ssh() {
  log "SSH hardening"
  local keys=/root/.ssh/authorized_keys conf=/etc/ssh/sshd_config.d/99-doorman-hardening.conf
  # Never disable password logins unless key-based root access is in place.
  grep -qE '(^|[[:space:]])(ssh-(ed25519|rsa)|ecdsa-sha2-|sk-(ssh|ecdsa))' "$keys" 2>/dev/null \
    || die "$keys has no public key; refusing to harden SSH (would lock root out)"

  local previous changed=0
  previous=$(mktemp)
  [[ -f $conf ]] && cp -- "$conf" "$previous"
  if write_if_changed "$conf" 0644 <<'EOF'
# Checkout Doorman — managed by deploy/provision-vps.sh
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
MaxAuthTries 4
EOF
  then changed=1; fi

  if ! sshd -t; then
    if [[ -s $previous ]]; then cp -- "$previous" "$conf"; else rm -f -- "$conf"; fi
    rm -f -- "$previous"
    die "sshd -t rejected the hardening config; previous state restored"
  fi
  rm -f -- "$previous"

  # sshd uses the first value it reads, so an earlier drop-in could shadow ours.
  local effective want
  effective=$(sshd -T 2>/dev/null)
  for want in '^permitrootlogin (prohibit-password|without-password)$' \
              '^passwordauthentication no$' '^kbdinteractiveauthentication no$' \
              '^x11forwarding no$' '^maxauthtries 4$'; do
    grep -qE "$want" <<<"$effective" \
      || die "effective sshd config does not match /$want/ — another file in /etc/ssh/sshd_config.d overrides $conf"
  done

  if (( changed )) && systemctl is-active --quiet ssh; then
    systemctl reload ssh
    info "sshd reloaded"
  fi
  info "root login: keys only; password and keyboard-interactive auth disabled"
}

setup_fail2ban() {
  log "fail2ban"
  local changed=0
  if write_if_changed /etc/fail2ban/jail.d/doorman-sshd.local 0644 <<'EOF'
# Checkout Doorman — managed by deploy/provision-vps.sh
[sshd]
enabled = true
maxretry = 5
bantime = 1h
findtime = 10m
EOF
  then changed=1; fi
  systemctl enable fail2ban >/dev/null 2>&1
  if (( changed )) || ! systemctl is-active --quiet fail2ban; then
    systemctl restart fail2ban
  fi
  local i
  for i in {1..20}; do
    fail2ban-client status sshd >/dev/null 2>&1 && { info "sshd jail active"; return 0; }
    sleep 1
  done
  die "fail2ban sshd jail did not come up"
}

setup_firewall() {
  log "Firewall (ufw)"
  # Only SSH and the public HTTP(S) edge are reachable; PostgreSQL (5432) and
  # the core API (3100) listen on loopback and are never opened here.
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw allow 22/tcp >/dev/null
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw --force enable >/dev/null
  ufw status | grep -q '^Status: active' || die "ufw is not active"
  info "default deny incoming; allow 22/tcp, 80/tcp, 443/tcp"
}

setup_auto_updates() {
  log "Unattended security updates"
  write_if_changed /etc/apt/apt.conf.d/20auto-upgrades 0644 <<'EOF' || true
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1
  info "enabled"
}

setup_user_and_dirs() {
  log "System user and directories"
  if ! id -u "$APP_USER" >/dev/null 2>&1; then
    adduser --system --group --home "$STATE_DIR" --shell /usr/sbin/nologin "$APP_USER" >/dev/null
    info "created system user $APP_USER"
  fi
  install -d -o "$APP_USER" -g "$APP_USER" -m 0755 "$STATE_DIR"
  install -d -o "$APP_USER" -g "$APP_USER" -m 0750 "$STATE_DIR/ip-intel" "$LOG_DIR"
  install -d -o root -g root -m 0755 "$APP_DIR" "$ETC_DIR"
}

install_postgres() {
  log "PostgreSQL $PG_VERSION (PGDG)"
  local codename
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")

  if [[ ! -s $PGDG_KEYRING ]]; then
    local tmp fpr
    tmp=$(mktemp -d)
    curl -fsSL "$PGDG_KEY_URL" -o "$tmp/pgdg.asc"
    GNUPGHOME="$tmp" gpg --batch --quiet --dearmor -o "$tmp/pgdg.gpg" "$tmp/pgdg.asc"
    fpr=$(GNUPGHOME="$tmp" gpg --batch --quiet --show-keys --with-colons "$tmp/pgdg.gpg" \
            | awk -F: '$1 == "fpr" { print $10; exit }')
    [[ $fpr == "$PGDG_KEY_FINGERPRINT" ]] || { rm -rf -- "$tmp"; die "PGDG signing key fingerprint mismatch: $fpr"; }
    install -o root -g root -m 0644 "$tmp/pgdg.gpg" "$PGDG_KEYRING"
    rm -rf -- "$tmp"
    info "installed PGDG signing key"
  fi

  if write_if_changed /etc/apt/sources.list.d/pgdg.list 0644 <<EOF
deb [signed-by=$PGDG_KEYRING] https://apt.postgresql.org/pub/repos/apt ${codename}-pgdg main
EOF
  then "${APT[@]}" update; fi

  "${APT[@]}" install "postgresql-${PG_VERSION}" "postgresql-client-${PG_VERSION}"

  [[ -d $PG_CONF_DIR ]] || pg_createcluster "$PG_VERSION" "$PG_CLUSTER"

  # Only the PostgreSQL 17 cluster may run: stop and disable any other cluster
  # (its data is left untouched).
  local ver name _rest
  while read -r ver name _rest; do
    [[ -n $ver ]] || continue
    [[ $ver == "$PG_VERSION" && $name == "$PG_CLUSTER" ]] && continue
    info "disabling extra cluster $ver/$name"
    systemctl stop "postgresql@${ver}-${name}.service" 2>/dev/null || true
    pg_ctlcluster "$ver" "$name" stop 2>/dev/null || true
    echo disabled > "/etc/postgresql/$ver/$name/start.conf"
  done < <(pg_lsclusters --no-header)
}

setup_backup_tooling() {
  log "WAL archive and backup tooling"
  install -d -o postgres -g postgres -m 0750 "$STATE_DIR/wal_archive" "$STATE_DIR/backups"

  if [[ ! -s $AGE_KEY ]]; then
    (umask 077 && age-keygen -o "$AGE_KEY" 2>/dev/null)
    info "generated age keypair $AGE_KEY"
  fi
  chown root:root "$AGE_KEY"
  chmod 0600 "$AGE_KEY"
  age-keygen -y "$AGE_KEY" | write_if_changed "$AGE_PUB" 0644 || true
  local recipient
  recipient=$(cat "$AGE_PUB")
  [[ $recipient == age1* ]] || die "could not derive age recipient from $AGE_KEY"

  if [[ ! -e $BACKUP_ENV ]]; then
    (umask 077 && cat > "$BACKUP_ENV" <<EOF
# Checkout Doorman backup settings — read by doorman-wal-archive.sh and doorman-backup.sh.
# Plain KEY=value lines only.

# age recipient that WAL archives and backups are encrypted to. The matching
# private key is $AGE_KEY — keep a copy of it OFF this server,
# otherwise off-site backups cannot be restored after losing the host.
AGE_RECIPIENT=$recipient

# Off-site copy (S3 / R2). Leave S3_BUCKET empty to keep backups local only.
S3_BUCKET=
S3_PREFIX=doorman
# Endpoint for S3-compatible stores, e.g. https://<account-id>.r2.cloudflarestorage.com
S3_ENDPOINT_URL=
# aws cli credentials (used unless RCLONE_REMOTE is set)
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_DEFAULT_REGION=auto
# Name of a configured rclone remote; when set, rclone is used instead of aws
RCLONE_REMOTE=
EOF
    )
    info "created $BACKUP_ENV"
  fi
  chown root:postgres "$BACKUP_ENV"
  chmod 0640 "$BACKUP_ENV"

  install -d -o root -g root -m 0755 /usr/local/lib/doorman
  install -o root -g root -m 0644 "$SCRIPT_DIR/doorman-offsite.sh" /usr/local/lib/doorman/offsite.sh
  install -o root -g root -m 0755 "$SCRIPT_DIR/doorman-wal-archive.sh" /usr/local/bin/doorman-wal-archive.sh
  install -o root -g root -m 0755 "$SCRIPT_DIR/doorman-backup.sh" /usr/local/bin/doorman-backup.sh
}

configure_postgres() {
  log "PostgreSQL configuration"
  local src="$SCRIPT_DIR/postgresql-doorman.conf" dst="$PG_CONF_DIR/conf.d/99-doorman.conf" restart=0
  install -d -o postgres -g postgres -m 0755 "$PG_CONF_DIR/conf.d"
  if ! cmp -s -- "$src" "$dst"; then
    install -o postgres -g postgres -m 0644 "$src" "$dst"
    restart=1
    info "installed $dst"
  fi
  systemctl enable postgresql.service >/dev/null 2>&1
  if (( ! restart )); then
    if ! pg_isready -q -h 127.0.0.1 -p "$PG_PORT"; then
      restart=1
    elif [[ $(pg_sql postgres "SELECT count(*) FROM pg_settings WHERE pending_restart") != 0 ]]; then
      restart=1
    fi
  fi
  if (( restart )); then
    systemctl restart "$PG_UNIT"
    info "restarted $PG_UNIT"
  fi
  local i
  for i in {1..30}; do
    pg_isready -q -h 127.0.0.1 -p "$PG_PORT" && break
    sleep 1
  done
  pg_isready -q -h 127.0.0.1 -p "$PG_PORT" || die "PostgreSQL is not accepting connections on 127.0.0.1:$PG_PORT"

  local version buffers listeners
  version=$(pg_sql postgres "SELECT version()")
  buffers=$(pg_sql postgres "SHOW shared_buffers")
  [[ $version == "PostgreSQL ${PG_VERSION}."* ]] || die "unexpected server version: $version"
  [[ $buffers == 768MB ]] || die "unexpected shared_buffers: $buffers"
  listeners=$(ss -Hltn "sport = :$PG_PORT" | awk '{ print $4 }' | sort -u | tr '\n' ' ')
  [[ $listeners == "127.0.0.1:$PG_PORT " ]] || die "PostgreSQL must listen only on 127.0.0.1:$PG_PORT (found: $listeners)"
  info "$version"
  info "shared_buffers = $buffers; listening on $listeners"
}

install_node() {
  log "Node.js $NODE_MAJOR LTS"
  local sums tarball sha version tmp
  sums=$(curl -fsSL "$NODE_DIST_URL/SHASUMS256.txt")
  read -r sha tarball < <(awk -v re="^node-v${NODE_MAJOR}[.][0-9]+[.][0-9]+-linux-x64[.]tar[.]xz$" '$2 ~ re { print $1, $2 }' <<<"$sums") || true
  [[ -n ${tarball:-} && ${#sha} -eq 64 ]] || die "could not find the linux-x64 tarball in $NODE_DIST_URL/SHASUMS256.txt"
  version=${tarball#node-}
  version=${version%-linux-x64.tar.xz}

  if [[ -x /usr/local/bin/node && $(/usr/local/bin/node -v 2>/dev/null) == "$version" ]]; then
    info "already at $version"
  else
    tmp=$(mktemp -d)
    curl -fsSL "$NODE_DIST_URL/$tarball" -o "$tmp/$tarball"
    echo "$sha  $tmp/$tarball" | sha256sum --check --status \
      || { rm -rf -- "$tmp"; die "SHA256 mismatch for $tarball"; }
    # Drop the bundled npm/corepack of any previous release before unpacking.
    rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack
    tar -xJf "$tmp/$tarball" -C /usr/local --strip-components=1 --no-same-owner \
      --exclude='*/CHANGELOG.md' --exclude='*/LICENSE' --exclude='*/README.md'
    rm -rf -- "$tmp"
    info "installed $version (SHA256 verified)"
  fi
  [[ $(/usr/local/bin/node -v) == v${NODE_MAJOR}.* ]] || die "node -v is not v${NODE_MAJOR}.x"
  /usr/local/bin/npm -v >/dev/null || die "npm is not working"
}

install_go() {
  log "Go (>= 1.$GO_MIN_MINOR)"
  "${APT[@]}" install golang-go
  local version minor
  version=$(go version | awk '{ print $3 }')
  minor=$(sed -E 's/^go1\.([0-9]+).*/\1/' <<<"$version")
  [[ $minor =~ ^[0-9]+$ ]] && (( minor >= GO_MIN_MINOR )) || die "Go >= 1.$GO_MIN_MINOR required, found $version"
  info "$version at $(command -v go)"
}

setup_databases() {
  log "Database role and databases"
  local pw db
  if [[ ! -s $DB_ENV ]]; then
    pw=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    (umask 077 && cat > "$DB_ENV" <<EOF
DATABASE_URL=postgres://doorman:${pw}@127.0.0.1:${PG_PORT}/doorman
TEST_DATABASE_URL=postgres://doorman:${pw}@127.0.0.1:${PG_PORT}/doorman_test
EOF
    )
    info "generated $DB_ENV"
  fi
  chown "root:$APP_USER" "$DB_ENV"
  chmod 0640 "$DB_ENV"
  pw=$(sed -n -E "s|^DATABASE_URL=postgres://doorman:([0-9a-f]{64})@127\.0\.0\.1:${PG_PORT}/doorman\$|\1|p" "$DB_ENV")
  [[ -n $pw ]] || die "cannot read the doorman password from $DB_ENV"

  # SQL goes over stdin so the password never appears in a process list.
  runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -p "$PG_PORT" -d postgres <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'doorman') THEN
    CREATE ROLE doorman LOGIN PASSWORD '${pw}';
  ELSE
    ALTER ROLE doorman LOGIN PASSWORD '${pw}';
  END IF;
END
\$\$;
SQL

  for db in doorman doorman_test; do
    if [[ $(pg_sql postgres "SELECT count(*) FROM pg_database WHERE datname = '$db'") == 0 ]]; then
      runuser -u postgres -- createdb -p "$PG_PORT" --owner=doorman "$db"
      info "created database $db"
    fi
    pg_sql "$db" "CREATE EXTENSION IF NOT EXISTS pgcrypto" >/dev/null
    [[ $(PGPASSWORD=$pw psql -X -At -h 127.0.0.1 -p "$PG_PORT" -U doorman -d "$db" \
           -c "SELECT current_user || '@' || current_database()") == "doorman@$db" ]] \
      || die "password login as doorman to $db failed"
    info "doorman@$db over 127.0.0.1:$PG_PORT OK (pgcrypto enabled)"
  done
}

install_systemd_units() {
  log "systemd units"
  local unit
  for unit in doorman-backup.service doorman-backup.timer doorman-ip-update.service doorman-ip-update.timer; do
    install -o root -g root -m 0644 "$SCRIPT_DIR/systemd/$unit" "/etc/systemd/system/$unit"
  done
  systemctl daemon-reload
  systemctl enable --now doorman-backup.timer >/dev/null 2>&1
  info "doorman-backup.timer enabled"
  # The IP index refresh needs the application code; enable it once deployed.
  if [[ -f $APP_DIR/packages/ip-intel/scripts/build-ip-index.mjs ]]; then
    systemctl enable --now doorman-ip-update.timer >/dev/null 2>&1
    info "doorman-ip-update.timer enabled"
  else
    info "doorman-ip-update.timer installed (enabled on a later run, once the app is in $APP_DIR)"
  fi
}

summary() {
  log "Provisioning complete"
  info "swap:      $(swapon --show=NAME,SIZE --noheadings | tr -s ' ' | tr '\n' ' ')"
  info "firewall:  $(ufw status | head -n 1)"
  info "postgres:  $(pg_sql postgres 'SHOW server_version') on 127.0.0.1:$PG_PORT"
  info "node:      $(/usr/local/bin/node -v), npm $(/usr/local/bin/npm -v)"
  info "go:        $(go version | awk '{ print $3 }')"
  info "db env:    $DB_ENV"
  info "backups:   $STATE_DIR/backups (timer: doorman-backup.timer)"
}

main() {
  preflight
  setup_swap
  setup_sysctl
  install_base_packages
  harden_ssh
  setup_fail2ban
  setup_firewall
  setup_auto_updates
  setup_user_and_dirs
  install_postgres
  setup_backup_tooling
  configure_postgres
  install_node
  install_go
  setup_databases
  install_systemd_units
  summary
}

main "$@"
