#!/usr/bin/env bash
# Checkout Doorman — optional off-site (S3 / R2) upload hook.
# Sourced by doorman-wal-archive.sh and doorman-backup.sh; installed as
# /usr/local/lib/doorman/offsite.sh. Does nothing unless S3_BUCKET is set in
# /etc/doorman/backup.env.
#
# Settings (all read from the environment):
#   S3_BUCKET        bucket name; empty disables off-site uploads
#   S3_PREFIX        key prefix inside the bucket (default: doorman)
#   S3_ENDPOINT_URL  custom endpoint for S3-compatible stores such as R2
#   RCLONE_REMOTE    rclone remote name; when set, rclone is used instead of aws
#   AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_DEFAULT_REGION  (aws cli)

offsite_enabled() {
  [[ -n "${S3_BUCKET:-}" ]]
}

_offsite_tool() {
  if [[ -n "${RCLONE_REMOTE:-}" ]]; then
    command -v rclone >/dev/null || { echo "offsite: RCLONE_REMOTE is set but rclone is not installed" >&2; return 1; }
    echo rclone
  else
    command -v aws >/dev/null || { echo "offsite: S3_BUCKET is set but the aws cli is not installed" >&2; return 1; }
    echo aws
  fi
}

# offsite_push <absolute-local-file> <remote-subdir>
offsite_push() {
  local file=$1 subdir=$2 tool key
  offsite_enabled || return 0
  tool=$(_offsite_tool) || return 1
  key="${S3_PREFIX:-doorman}/${subdir}/$(basename -- "$file")"
  if [[ $tool == rclone ]]; then
    rclone copyto --quiet "$file" "${RCLONE_REMOTE}:${S3_BUCKET}/${key}"
  else
    aws s3 cp --only-show-errors ${S3_ENDPOINT_URL:+--endpoint-url "$S3_ENDPOINT_URL"} \
      "$file" "s3://${S3_BUCKET}/${key}"
  fi
}

# offsite_sync <absolute-local-dir> <remote-subdir>
# Uploads whatever is missing remotely; never deletes remote objects.
offsite_sync() {
  local dir=$1 subdir=$2 tool key
  offsite_enabled || return 0
  tool=$(_offsite_tool) || return 1
  key="${S3_PREFIX:-doorman}/${subdir}"
  if [[ $tool == rclone ]]; then
    rclone copy --quiet --exclude '.*' "$dir" "${RCLONE_REMOTE}:${S3_BUCKET}/${key}"
  else
    aws s3 sync --only-show-errors --exclude '.*' ${S3_ENDPOINT_URL:+--endpoint-url "$S3_ENDPOINT_URL"} \
      "$dir" "s3://${S3_BUCKET}/${key}"
  fi
}
