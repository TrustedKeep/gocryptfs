#!/usr/bin/env bash
#
# Runs search on its keep backend, built from your search and gocryptfs checkouts, on the gatehouse docker stack's
# network, so search's TKFS -search index mount gets its keys from keep. Start the stack first. See README.md.
#
# Usage: search-on-keep.sh <command>
#
#   up                             build, start search, wait for keep to approve it and for its index mount
#   test                           end-to-end checks: remount, rekey, block, search restart
#   admin <METHOD> <path> [json]   call the gateway's TKFS admin API, e.g. admin GET /instances
#   shell | logs | down            a shell in search's container, search's log, or remove search
#   -h                             this help
#
# Environment: SEARCH_DIR (search checkout), STACK_CERTS (the stack's docker/certs), STACK_NETWORK (default gw_gw),
# STACK_ADMIN_URL (the gateway's TKFS admin API).
#
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

USAGE="usage: search-on-keep.sh up | test | admin <METHOD> <path> [json] | shell | logs | down | -h"
STACK_CERTS="${STACK_CERTS:-${TK_SRC}/gatehouse/docker/certs}"
NETWORK="${STACK_NETWORK:-gw_gw}"
# The stack's stunnel port presents the admin1 cert to the gateway's admin API.
ADMIN_URL="${STACK_ADMIN_URL:-http://localhost:13271/api/v1/tkfsdatakey}"
STATE="${HERE}/state/keep"
SEARCH=tkfs-search-keep
TENANT=local_dev
# keep approves search's CSR on its own, but search waits up to five minutes for it.
SEARCH_WAIT=330

check_stack() {
  docker network inspect "${NETWORK}" >/dev/null 2>&1 || die "no network ${NETWORK}; start the gatehouse stack, or set STACK_NETWORK"
  call "${ADMIN_URL}/instances" >/dev/null || die "the gateway's admin API at ${ADMIN_URL} does not answer; is the stack up?"
  [ -r "${STACK_CERTS}/local_dev_signer.crt" ] && [ -r "${STACK_CERTS}/local_dev_signer.key" ] ||
    die "no stack signer in ${STACK_CERTS}; set STACK_CERTS to the stack's docker/certs"
}

admin() {
  local data=()
  [ $# -ge 3 ] && data=(-d "$3")
  call -H 'Content-Type: application/json' -X "$1" "${ADMIN_URL}$2" ${data[@]+"${data[@]}"}
}

# bootstrap_config signs search's CSR with the stack's tenant signer, which keep approves without an admin. search
# takes the signer as base64 DER, and the key only as PKCS#8.
bootstrap_config() {
  local cert key
  cert="$(openssl x509 -in "${STACK_CERTS}/local_dev_signer.crt" -outform DER | base64 | tr -d '\n')" || die "reading the signer cert"
  key="$(openssl pkcs8 -topk8 -nocrypt -in "${STACK_CERTS}/local_dev_signer.key" -outform DER | base64 | tr -d '\n')" ||
    die "reading the signer key"
  jq -n --arg cert "${cert}" --arg key "${key}" --arg t "${TENANT}" \
    '{TenantID: $t, Bootstrap: true, DnsName: "search", AltNames: ["localhost", "search"],
      DefaultAdmins: ["CN=LOCAL_DEV_ADMIN1;O=TK-DEV"], TKHosts: {primary: ["kms"]}, ApprovalCert: $cert, ApprovalKey: $key}'
}

instances() { admin GET /instances | jq -c '[.[] | select(.Route == "search")]'; }
rekey() { admin POST "/instance/$1/$2/rekey" >/dev/null; }
block() { admin POST /block "{\"NodeID\":\"$1\",\"Reason\":\"search-on-keep.sh test\"}" >/dev/null; }
unblock() { admin DELETE "/block?nodeID=$1" >/dev/null; }

keep_test() {
  check "search's ramdisk selects keep" in_search "[ ! -e ${INSTALL}/ramdisk/gw.provider ] && [ ! -e ${INSTALL}/ramdisk/gw.namespace ]"
  check "search's ramdisk holds keep's tenant token" in_search "[ -s ${INSTALL}/ramdisk/gw.token ]"
  search_test
}

case "${1:-}" in
  "" | -h | -help | --help | help) usage ;;
  up)
    need docker go jq openssl curl
    check_stack
    mkdir -p "${STATE}"
    [ -s "${STATE}/machine-id" ] || openssl rand -hex 16 >"${STATE}/machine-id"
    build_clients
    start_search
    bootstrap_config | bootstrap_search
    show_ramdisk
    say "up; run ./search-on-keep.sh test"
    ;;
  test) keep_test ;;
  admin)
    shift
    [ $# -ge 2 ] || die "${USAGE}"
    admin "$@"
    echo
    ;;
  shell) exec docker exec -it "${SEARCH}" sh ;;
  logs) docker exec "${SEARCH}" cat /var/log/tksearch.log ;;
  down)
    docker rm -f "${SEARCH}" >/dev/null 2>&1 || true
    say "removed search; keep still holds its KEKs and instance records until the stack goes down"
    ;;
  *) die "${USAGE}" ;;
esac
