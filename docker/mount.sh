#!/usr/bin/env bash
#
# Builds the tkfs-mount image and mounts one TKFS filesystem in its own container, named tkfs-<name>, on the
# gatehouse stack's network. Ctrl-C unmounts. See README.md.
#
#   mount.sh [-k] <name> [cert]    cert is a dir under certs/, default tkfs_host1; -k keeps the name's
#                                  earlier filesystem instead of making a fresh one
#
set -euo pipefail

USAGE="usage: mount.sh [-k] <name> [cert]"
KEEP=0
while getopts k opt; do
  case "${opt}" in
    k) KEEP=1 ;;
    *) echo >&2 "${USAGE}"; exit 1 ;;
  esac
done
shift $((OPTIND - 1))

NAME="${1:?${USAGE}}"
CERT="${2:-tkfs_host1}"
HERE="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"

# The name is also a directory in the state volume, so "." and ".." are refused.
[[ "${NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || { echo >&2 "Name ${NAME}: use letters, digits, _ . -"; exit 1; }

[ -f "${HERE}/certs/${CERT}/client.cert.pem" ] || { echo >&2 "No cert dir ${HERE}/certs/${CERT}; run certs.sh"; exit 1; }
docker network inspect "${STACK_NETWORK:-gw_gw}" >/dev/null 2>&1 || {
  echo >&2 "No network ${STACK_NETWORK:-gw_gw}; start the gatehouse stack, or set STACK_NETWORK"
  exit 1
}
"${HERE}/build.sh"

cd "${HERE}"
exec docker compose run --rm --name "tkfs-${NAME}" -e KEEP="${KEEP}" mount "${NAME}" "${CERT}"
