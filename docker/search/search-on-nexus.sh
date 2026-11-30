#!/usr/bin/env bash
#
# Runs Nexus and search on its Nexus backend, built from your crypt, search and gocryptfs checkouts, so search's
# TKFS -search index mount gets its keys from Nexus. See README.md.
#
# Usage: search-on-nexus.sh <command>
#
#   up                             build, start Nexus and search, wait for search's index mount
#   test                           end-to-end checks: remount, rekey, block, search restart
#   admin <METHOD> <path> [json]   call Nexus's admin API, e.g. admin GET /api/search/tkfs/tenant1/instance
#   shell | logs | down            a shell in search's container, search's log, or remove everything
#   -h                             this help
#
# Environment: CRYPT_DIR (crypt checkout), SEARCH_DIR (search checkout), NAMESPACE (default tenant1),
# NEXUS_ADMIN_PORT (default 19001).
#
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/common.sh"

USAGE="usage: search-on-nexus.sh up | test | admin <METHOD> <path> [json] | shell | logs | down | -h"
NAMESPACE="${NAMESPACE:-tenant1}"
ADMIN_PORT="${NEXUS_ADMIN_PORT:-19001}"
STATE="${HERE}/state/nexus"
NETWORK=tkfs-search-nexus
NEXUS=tkfs-nexus
SEARCH=tkfs-search-nexus
VOLUME=tkfs-nexus-data
# search's cert CN; Nexus maps it to a user and lets it make TKFS calls as a system subject.
CN=search-connector

# resolve_crypt finds the crypt checkout; only up needs it.
resolve_crypt() {
  [ -d "${CRYPT_DIR:-${TK_SRC}/crypt}" ] || die "no crypt checkout at ${CRYPT_DIR:-${TK_SRC}/crypt}; set CRYPT_DIR"
  CRYPT_DIR="$(cd "${CRYPT_DIR:-${TK_SRC}/crypt}" && pwd -P)"
  E2E="${CRYPT_DIR}/modules/search/e2e"
}

make_certs() {
  [ -f "${STATE}/certs/lizard-client.crt" ] && openssl x509 -checkend 86400 -noout -in "${STATE}/certs/lizard-client.crt" >/dev/null && return 0
  say "making certs with crypt's e2e kit"
  mkdir -p "${STATE}"
  # The kit's lizard-client cert is CN=admin, Nexus's built-in admin.
  sed "s#\"/CN=admin/street=#\"/CN=${CN}/street=#" "${E2E}/gen-certs.sh" >"${STATE}/gen-certs.sh"
  grep -q "/CN=${CN}/" "${STATE}/gen-certs.sh" || die "crypt's ${E2E}/gen-certs.sh changed; update make_certs"
  run bash "${STATE}/gen-certs.sh"
  cp "${E2E}/machine-id" "${STATE}/machine-id"
}

# build_nexus builds crypt's root package in a Go container, from the host module cache so it needs no
# private-module credentials. pg_query_go, through ztsql, is cgo.
build_nexus() {
  local go_image dist="${CRYPT_DIR}/aui/dist" made=""
  go_image="golang:$(grep -Eo -m1 '^go +[0-9]+[.][0-9]+([.][0-9]+)?' "${CRYPT_DIR}/go.mod" | awk '{print $2}')"
  say "building Nexus $(cd "${CRYPT_DIR}" && git rev-parse --short HEAD) in ${go_image}"
  (cd "${CRYPT_DIR}" && run go mod download)
  # The admin UI is embedded and gitignored; an empty page stands in for it.
  if ! compgen -G "${dist}/admin-ui/browser/*" >/dev/null; then
    [ -d "${dist}" ] && made="${dist}/admin-ui/browser/index.html" || made="${dist}"
    mkdir -p "${dist}/admin-ui/browser" && touch "${dist}/admin-ui/browser/index.html"
    trap "rm -rf '${made}'" EXIT
    trap 'exit 130' INT TERM
  fi
  mkdir -p "${STATE}/nexus-bin"
  local status=0
  run docker run --rm -v "${CRYPT_DIR}:/src/crypt:ro" -v "$(go env GOMODCACHE):/go/pkg/mod:ro" \
    -v tkfs-search-gobuild:/root/.cache/go-build -v "${STATE}/nexus-bin:/out" \
    -w /src/crypt -e GOPROXY=off -e GOFLAGS=-mod=readonly "${go_image}" go build -buildvcs=false -trimpath -o /out/nexus . || status=$?
  if [ -n "${made}" ]; then
    rm -rf "${made}"
    trap - EXIT INT TERM
  fi
  [ "${status}" -eq 0 ] || die "the Nexus build failed"
  echo "${go_image}" >"${STATE}/go-image"
}

write_config() {
  cat >"${STATE}/nexus.toml" <<EOF
name = "nexus-tkfs-search"
autoinitialize = true
authtypes = "any"
port = 9000
adminport = 9001
healthport = 8000
datapath = "/nexus-data"
disablememlock = true
ocspverificationtype = -1
capempath = "/tk/certs/ca.crt"
certificatepath = "/tk/certs/nexus-server.pem"

[store]
storetype = "boltdb"

[seal]
sealtype = "direct"

[search]
enabled = true
port = 9082
lizardurl = "https://search:8888"
proxydn = "CN=nexus-search-proxy"
proxycertpath = "/tk/certs/proxy.crt"
proxykeypath = "/tk/certs/proxy.key"
proxycapath = "/tk/certs/ca.crt"
systemsubjects = ["${CN}"]
EOF
}

# start_nexus keeps the data volume, so KEKs survive; the first boot writes the admin password and the unseal key
# to /nexus-data/initialization.json.
start_nexus() {
  docker network inspect "${NETWORK}" >/dev/null 2>&1 || run docker network create "${NETWORK}"
  docker rm -f "${NEXUS}" >/dev/null 2>&1 || true
  say "starting Nexus in ${NEXUS}, admin API on https://localhost:${ADMIN_PORT}"
  run docker run -d --name "${NEXUS}" --network "${NETWORK}" --network-alias nexus \
    -v "${STATE}/nexus-bin/nexus:/app/nexus:ro" -v "${STATE}/nexus.toml:/nexus.toml:ro" -v "${STATE}/certs:/tk/certs:ro" \
    -v "${VOLUME}:/nexus-data" -p "127.0.0.1:${ADMIN_PORT}:9001" --entrypoint /app/nexus "$(cat "${STATE}/go-image")" /nexus.toml
  wait_for 60 sh -c "docker logs ${NEXUS} 2>&1 | grep -q 'Starting Search module API'" || {
    docker logs --tail 15 "${NEXUS}" >&2
    die "Nexus did not start its Search API; its log is above"
  }
}

admin() {
  local pw tok data=()
  [ $# -ge 3 ] && data=(-d "$3")
  pw="$(docker exec "${NEXUS}" cat /nexus-data/initialization.json | jq -r '.Admins[0].Password')" || return 1
  tok="$(call --cacert "${STATE}/certs/ca.crt" -u "admin:${pw}" "https://localhost:${ADMIN_PORT}/authenticate" | jq -r .Token)" || return 1
  call --cacert "${STATE}/certs/ca.crt" -H "Authorization: Bearer ${tok}" -H 'Content-Type: application/json' \
    -X "$1" "https://localhost:${ADMIN_PORT}$2" ${data[@]+"${data[@]}"}
}

# provision makes search's user and namespace; both may exist from an earlier up.
provision() {
  local out
  say "provisioning user ${CN} and namespace ${NAMESPACE}"
  out="$(admin PUT /api/user "{\"Username\":\"${CN}\",\"Password\":\"$(openssl rand -hex 12)\",\"Admin\":false}" 2>&1)" ||
    grep -q 'user already exists' <<<"${out}" || die "creating user ${CN}: ${out}"
  [ "${NAMESPACE}" = default ] || run admin PUT /api/namespace "{\"Name\":\"${NAMESPACE}\"}"
}

bootstrap_config() {
  jq -n --rawfile ca "${STATE}/certs/ca.crt" --rawfile cert "${STATE}/certs/lizard-client.crt" \
    --rawfile key "${STATE}/certs/lizard-client.key" --arg ns "${NAMESPACE}" \
    '{TenantID: "local_dev", Bootstrap: true, DnsName: "search", AltNames: ["localhost", "search"],
      DefaultAdmins: ["CN=LOCAL_DEV_ADMIN1;O=TK-DEV"], Backend: "nexus",
      Nexus: {Endpoints: ["nexus:9082"], Namespace: $ns, CACertPEM: $ca, ClientCert: $cert, ClientKey: $key}}'
}

instances() { admin GET "/api/search/tkfs/${NAMESPACE}/instance" | jq -c '.instances // []'; }
rekey() { admin POST "/api/search/tkfs/${NAMESPACE}/instance/$1/$2/rekey" >/dev/null; }
block() { admin POST "/api/search/tkfs/${NAMESPACE}/policy/block" "{\"NodeID\":\"$1\",\"Reason\":\"search-on-nexus.sh test\"}" >/dev/null; }
unblock() { admin DELETE "/api/search/tkfs/${NAMESPACE}/policy/block?nodeID=$1" >/dev/null; }

not_in_default() { admin GET /api/search/tkfs/default/instance | jq -e --arg n "$1" '(.instances // []) | all(.NodeID != $n)'; }

nexus_test() {
  local idx
  check "search's ramdisk selects Nexus" in_search "[ \"\$(cat ${INSTALL}/ramdisk/gw.provider)\" = nexus ]"
  check "search's ramdisk names namespace ${NAMESPACE}" in_search "[ \"\$(cat ${INSTALL}/ramdisk/gw.namespace)\" = ${NAMESPACE} ]"
  if [ "${NAMESPACE}" != default ]; then
    idx="$(index_node)" || die "could not read the NodeID of search's index"
    check "Nexus did not file search's index under default" not_in_default "${idx}"
  fi
  search_test
}

case "${1:-}" in
  "" | -h | -help | --help | help) usage ;;
  up)
    need docker go jq openssl curl
    check_openssl
    resolve_crypt
    make_certs
    build_nexus
    build_clients
    write_config
    start_nexus
    provision
    start_search
    bootstrap_config | bootstrap_search
    show_ramdisk
    say "up; run ./search-on-nexus.sh test"
    ;;
  test) nexus_test ;;
  admin)
    shift
    [ $# -ge 2 ] || die "${USAGE}"
    admin "$@"
    echo
    ;;
  shell) exec docker exec -it "${SEARCH}" sh ;;
  logs) docker exec "${SEARCH}" cat /var/log/tksearch.log ;;
  down)
    docker rm -f "${SEARCH}" "${NEXUS}" >/dev/null 2>&1 || true
    docker network rm "${NETWORK}" >/dev/null 2>&1 || true
    docker volume rm "${VOLUME}" >/dev/null 2>&1 || true
    say "removed; Nexus's KEKs are gone, so filesystems it keyed can never mount again"
    ;;
  *) die "${USAGE}" ;;
esac
