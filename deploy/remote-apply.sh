#!/usr/bin/env bash
# Checkout Doorman — upload deploy/ to the VPS and run provision-vps.sh there.
#
#   DOORMAN_VPS_HOST=203.0.113.10 DOORMAN_SSH_KEY=~/.ssh/id_ed25519 deploy/remote-apply.sh
#
# Settings (environment, or an untracked .deploy.env file in the repo root):
#   DOORMAN_VPS_HOST   server address (required), e.g. 203.0.113.10
#   DOORMAN_SSH_KEY    path to the SSH private key (required)
#   DOORMAN_VPS_USER   SSH user (default: root)
#   DOORMAN_VPS_PORT   SSH port (default: 22)
set -euo pipefail

DEPLOY_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(dirname -- "$DEPLOY_DIR")
REMOTE_DIR=/opt/checkout-doorman/deploy

if [[ -r $REPO_ROOT/.deploy.env ]]; then
  set -a
  # shellcheck disable=SC1091
  . "$REPO_ROOT/.deploy.env"
  set +a
fi

: "${DOORMAN_VPS_HOST:?set DOORMAN_VPS_HOST to the server address}"
: "${DOORMAN_SSH_KEY:?set DOORMAN_SSH_KEY to the SSH private key path}"
[[ -r $DOORMAN_SSH_KEY ]] || { echo "SSH key not readable: $DOORMAN_SSH_KEY" >&2; exit 1; }

target="${DOORMAN_VPS_USER:-root}@${DOORMAN_VPS_HOST}"
ssh_cmd=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30
         -p "${DOORMAN_VPS_PORT:-22}" -i "$DOORMAN_SSH_KEY" "$target")

echo "==> Uploading deploy/ to $target:$REMOTE_DIR"
tar -C "$DEPLOY_DIR" -czf - . | "${ssh_cmd[@]}" "
  set -e
  mkdir -p $REMOTE_DIR
  find $REMOTE_DIR -mindepth 1 -delete
  tar -xzf - -C $REMOTE_DIR --no-same-owner
  chmod 0755 $REMOTE_DIR/*.sh
"

echo "==> Running provision-vps.sh on $target"
"${ssh_cmd[@]}" "bash $REMOTE_DIR/provision-vps.sh"
