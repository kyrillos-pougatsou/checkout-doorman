#!/usr/bin/env bash
# Checkout Doorman — PostgreSQL archive_command.
#   archive_command = '/usr/local/bin/doorman-wal-archive.sh %p %f'
#
# Compresses one WAL segment with zstd into the local archive directory
# (<name>.zst), encrypting it with age (<name>.zst.age) when AGE_RECIPIENT is
# set in /etc/doorman/backup.env, and pushes it off-site when S3_BUCKET is set.
# Old archives are pruned on every call (age and total-size caps) so the
# archive can never fill the disk.
#
# Exit status follows the archive_command contract: 0 only once the segment is
# durably stored locally. An off-site upload failure is logged but does not
# fail archiving (the daily backup job re-syncs the archive directory), so a
# remote outage cannot make WAL pile up in pg_wal.
#
# Restore counterpart (restore_command), for an encrypted archive:
#   age -d -i /path/to/backup-age.key /var/lib/doorman/wal_archive/%f.zst.age | zstd -dq -o %p
set -euo pipefail
umask 027

ARCHIVE_DIR=${DOORMAN_WAL_ARCHIVE_DIR:-/var/lib/doorman/wal_archive}
BACKUP_ENV=${DOORMAN_BACKUP_ENV:-/etc/doorman/backup.env}
OFFSITE_LIB=${DOORMAN_OFFSITE_LIB:-/usr/local/lib/doorman/offsite.sh}
RETENTION_DAYS=${DOORMAN_WAL_RETENTION_DAYS:-7}
MAX_BYTES=${DOORMAN_WAL_MAX_BYTES:-$((4 * 1024 * 1024 * 1024))}

log() { echo "doorman-wal-archive: $*" >&2; }

if [[ $# -ne 2 ]]; then
  log "usage: $0 <wal-path %p> <wal-file-name %f>"
  exit 2
fi
src=$1
name=$2

if [[ ! $name =~ ^[0-9A-Za-z._-]+$ ]]; then
  log "refusing unexpected WAL file name: $name"
  exit 2
fi
if [[ ! -r $src ]]; then
  log "WAL segment is not readable: $src"
  exit 1
fi

if [[ -r $BACKUP_ENV ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$BACKUP_ENV"
  set +a
fi

mkdir -p -- "$ARCHIVE_DIR"

sha=$(sha256sum -- "$src" | cut -d' ' -f1)

if [[ -n "${AGE_RECIPIENT:-}" ]]; then
  dest="$ARCHIVE_DIR/$name.zst.age"
else
  dest="$ARCHIVE_DIR/$name.zst"
fi
# Checksum of the plaintext segment: lets a retry prove an already-archived
# (possibly encrypted) file is identical without needing the private key.
sidecar="$dest.sha256"

prune() {
  # Timeline history files are tiny and needed by every later recovery: keep them.
  find "$ARCHIVE_DIR" -maxdepth 1 -type f -name '.tmp.*' -mmin +60 -delete
  find "$ARCHIVE_DIR" -maxdepth 1 -type f ! -name '*.history*' ! -name '.tmp.*' \
    -mmin "+$((RETENTION_DAYS * 1440))" -delete

  local total size path
  total=$(find "$ARCHIVE_DIR" -maxdepth 1 -type f -printf '%s\n' | awk '{ s += $1 } END { print s + 0 }')
  (( total > MAX_BYTES )) || return 0
  while IFS=$'\t' read -r _ size path; do
    (( total > MAX_BYTES )) || break
    rm -f -- "$path"
    total=$(( total - size ))
  done < <(find "$ARCHIVE_DIR" -maxdepth 1 -type f ! -name '*.history*' ! -name '.tmp.*' \
             -printf '%T@\t%s\t%p\n' | sort -n)
}

push_offsite() {
  [[ -n "${S3_BUCKET:-}" ]] || return 0
  if [[ ! -r $OFFSITE_LIB ]]; then
    log "S3_BUCKET is set but $OFFSITE_LIB is missing; skipping upload of $name"
    return 0
  fi
  # Runs in a child shell so a hung upload can be timed out.
  timeout 120 bash -c '. "$1"; offsite_push "$2" wal' _ "$OFFSITE_LIB" "$dest" \
    || log "off-site upload of $name failed; the backup job will re-sync it"
}

if [[ -e $dest ]]; then
  # PostgreSQL may re-submit a segment after a crash: succeed only if identical.
  if [[ -r $sidecar && $(cut -d' ' -f1 < "$sidecar") == "$sha" ]]; then
    exit 0
  fi
  log "refusing to overwrite $dest with different content"
  exit 1
fi

tmp="$ARCHIVE_DIR/.tmp.$name.$$"
trap 'rm -f -- "$tmp" "$tmp.sha256"' EXIT

if [[ -n "${AGE_RECIPIENT:-}" ]]; then
  zstd -1 -q -c -- "$src" | age -r "$AGE_RECIPIENT" -o "$tmp"
else
  zstd -1 -q -c -- "$src" > "$tmp"
fi
[[ -s $tmp ]] || { log "empty archive output for $name"; exit 1; }
printf '%s  %s\n' "$sha" "$name" > "$tmp.sha256"

# Durable before reporting success: PostgreSQL may recycle the segment afterwards.
sync -- "$tmp" "$tmp.sha256"
mv -- "$tmp.sha256" "$sidecar"
mv -- "$tmp" "$dest"
sync -- "$ARCHIVE_DIR"
trap - EXIT

push_offsite
prune || log "pruning failed (archive of $name itself succeeded)"
exit 0
