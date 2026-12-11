#!/usr/bin/env bash
# Checkout Doorman — daily PostgreSQL backup (zstd -9 + age).
# Installed as /usr/local/bin/doorman-backup.sh, run by doorman-backup.timer.
#
# Each run writes into /var/lib/doorman/backups:
#   doorman-<UTC stamp>.dump.zst.age     logical: pg_dump --format=custom of the app database
#   basebackup-<UTC stamp>.tar.zst.age   physical: pg_basebackup, the base that the WAL
#                                        archive is replayed onto for point-in-time recovery
# Backups are always encrypted: to AGE_RECIPIENT from /etc/doorman/backup.env,
# or else to the local public key /etc/doorman/backup-age.pub. The 14 newest
# backups of each kind are kept locally; new files and the WAL archive are
# pushed off-site when S3_BUCKET is configured.
#
# Restore:
#   age -d -i backup-age.key doorman-<stamp>.dump.zst.age | zstd -d | pg_restore -d doorman
#   age -d -i backup-age.key basebackup-<stamp>.tar.zst.age | zstd -d | tar -x -C <new PGDATA>
set -euo pipefail
umask 027

# pg_dump / pg_basebackup authenticate as the postgres superuser via peer auth.
if [[ $(id -u) -eq 0 ]]; then
  exec runuser -u postgres -- "$0" "$@"
fi

BACKUP_DIR=${DOORMAN_BACKUP_DIR:-/var/lib/doorman/backups}
WAL_ARCHIVE_DIR=${DOORMAN_WAL_ARCHIVE_DIR:-/var/lib/doorman/wal_archive}
BACKUP_ENV=${DOORMAN_BACKUP_ENV:-/etc/doorman/backup.env}
AGE_PUBKEY_FILE=${DOORMAN_AGE_PUBKEY_FILE:-/etc/doorman/backup-age.pub}
OFFSITE_LIB=${DOORMAN_OFFSITE_LIB:-/usr/local/lib/doorman/offsite.sh}

log() { echo "doorman-backup: $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

if [[ -r $BACKUP_ENV ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$BACKUP_ENV"
  set +a
fi

DB_NAME=${DOORMAN_BACKUP_DB:-doorman}
PGPORT=${DOORMAN_BACKUP_PGPORT:-5432}
KEEP=${DOORMAN_BACKUP_KEEP:-14}
PHYSICAL=${DOORMAN_BACKUP_PHYSICAL:-1}
export PGPORT

recipient=${AGE_RECIPIENT:-}
if [[ -z $recipient && -r $AGE_PUBKEY_FILE ]]; then
  recipient=$(grep -m1 '^age1' "$AGE_PUBKEY_FILE" || true)
fi
[[ $recipient == age1* ]] || die "no age recipient: set AGE_RECIPIENT in $BACKUP_ENV or create $AGE_PUBKEY_FILE"

mkdir -p -- "$BACKUP_DIR"
exec 9> "$BACKUP_DIR/.lock"
flock -n 9 || die "another backup run holds $BACKUP_DIR/.lock"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
created=()
tmp=
trap '[[ -z $tmp ]] || rm -f -- "$tmp"' EXIT

# seal <final-name> <producer command...>: producer stdout -> zstd -9 -> age -> file
seal() {
  local final="$BACKUP_DIR/$1"
  shift
  tmp="$BACKUP_DIR/.tmp.$stamp.$$"
  "$@" | zstd -9 -q -c | age -r "$recipient" -o "$tmp"
  [[ -s $tmp ]] || die "empty backup output for $final"
  sync -- "$tmp"
  mv -- "$tmp" "$final"
  tmp=
  created+=("$final")
  log "wrote $final ($(stat -c %s -- "$final") bytes)"
}

# keep_newest <glob>: delete all but the $KEEP newest matching backups
keep_newest() {
  local pattern=$1 path
  while IFS= read -r path; do
    rm -f -- "$path"
    log "pruned $path"
  done < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name "$pattern" -printf '%T@\t%p\n' \
             | sort -rn | tail -n "+$((KEEP + 1))" | cut -f2-)
}

# pg_dump's own compression is disabled so zstd -9 does all of it.
seal "doorman-$stamp.dump.zst.age" \
  pg_dump --format=custom --compress=0 --no-password --dbname="$DB_NAME"

if [[ $PHYSICAL == 1 ]]; then
  seal "basebackup-$stamp.tar.zst.age" \
    pg_basebackup --pgdata=- --format=tar --wal-method=fetch --checkpoint=fast --no-password
fi

find "$BACKUP_DIR" -maxdepth 1 -type f -name '.tmp.*' -mmin +1440 -delete
keep_newest 'doorman-*.dump.zst.age'
keep_newest 'basebackup-*.tar.zst.age'

if [[ -n "${S3_BUCKET:-}" ]]; then
  [[ -r $OFFSITE_LIB ]] || die "S3_BUCKET is set but $OFFSITE_LIB is missing"
  # shellcheck disable=SC1090
  . "$OFFSITE_LIB"
  for f in "${created[@]}"; do
    offsite_push "$f" backups || die "off-site upload failed for $f (the local copy is intact)"
  done
  # Catch up any WAL segments whose inline upload failed.
  offsite_sync "$WAL_ARCHIVE_DIR" wal || die "off-site WAL sync failed (local archive is intact)"
  log "off-site upload complete"
fi

log "backup $stamp complete"
