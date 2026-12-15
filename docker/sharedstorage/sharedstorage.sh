#!/usr/bin/env bash
#
# Mounts one TKFS cipherdir with -sharedstorage from two containers, a and b, on the gatehouse docker stack's
# network. They stand for two hosts: each has its own client cert and NodeID, and the cipherdir is on a Docker
# volume both containers mount. Start the stack first. See README.md.
#
# Usage: sharedstorage.sh [-d] <command>
#
#   -d                             mount with gocryptfs -d: debug output, plaintext file names included, in the
#                                  mount logs (up and test)
#   up                             build gocryptfs, set up the gateway's TKFS policy, make a fresh filesystem,
#                                  and mount it in both containers
#   test                           end-to-end checks: cross-mount reads and writes, records, rekey, block, fsck
#   admin <METHOD> <path> [json]   call the gateway's TKFS admin API, e.g. admin GET /instances
#   shell <a|b> | logs <a|b>       a shell in that container, or its mount's log
#   down                           remove both containers and the shared volume
#   -h                             this help
#
# Environment: TKFS_CERTS (a docker/certs made by ../certs.sh), STACK_NETWORK (default gw_gw), STACK_ADMIN_URL
# (the gateway's TKFS admin API), GATEWAY (default gateway:7083).
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
GOCRYPTFS_DIR="$(cd "${HERE}/../.." && pwd -P)"
USAGE="usage: sharedstorage.sh [-d] up | test | admin <METHOD> <path> [json] | shell <a|b> | logs <a|b> | down | -h"
TKFS_CERTS="${TKFS_CERTS:-${HERE}/../certs}"
NETWORK="${STACK_NETWORK:-gw_gw}"
# The stack's stunnel port presents the admin1 cert to the gateway's admin API.
ADMIN_URL="${STACK_ADMIN_URL:-http://localhost:13271/api/v1/tkfsdatakey}"
GATEWAY="${GATEWAY:-gateway:7083}"
# -d, accepted anywhere on the command line, adds gocryptfs -d to the mounts.
DEBUG=
ARGS=()
for a in "$@"; do
  case "${a}" in
    -d | --debug) DEBUG=-d ;;
    *) ARGS+=("${a}") ;;
  esac
done
set -- ${ARGS[@]+"${ARGS[@]}"}
STATE="${HERE}/state"
VOLUME=tkfs-sharedstorage
CIPHER=/shared/cipher
MNT=/m/mnt
LOG=/m/mount.log
BIN=/tkfs/bin/gocryptfs
PASSES=0
FAILS=0

say() { echo "== $*"; }
die() { echo >&2 "error: $*"; exit 1; }
usage() { awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 { exit }' "${BASH_SOURCE[0]}"; }
need() { for c in "$@"; do command -v "${c}" >/dev/null || die "${c} is required"; done; }

# run shows a command's output only when it fails.
run() {
  local out
  out="$("$@" 2>&1)" || { echo >&2 "${out}"; return 1; }
}

# wait_for <seconds> <command...> retries the command once a second until it succeeds.
wait_for() {
  local n="$1" i
  shift
  for ((i = 0; i < n; i++)); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

# call <curl args...> prints the response body. A transport error or an HTTP status of 400 or more fails, with the
# status and body on stderr.
call() {
  local out code
  out="$(mktemp)"
  code="$(curl -s -o "${out}" -w '%{http_code}' "$@")" || code=000
  if [ "${code}" -ge 200 ] 2>/dev/null && [ "${code}" -lt 400 ]; then
    cat "${out}"
    rm -f "${out}"
    return 0
  fi
  echo >&2 "HTTP ${code}: $(head -c 300 "${out}")"
  rm -f "${out}"
  return 1
}

admin() {
  local data=()
  [ $# -ge 3 ] && data=(-d "$3")
  call -H 'Content-Type: application/json' -X "$1" "${ADMIN_URL}$2" ${data[@]+"${data[@]}"}
}

# check <description> <command...> records a pass or a failure.
check() {
  local what="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS ${what}"
    PASSES=$((PASSES + 1))
  else
    echo "FAIL ${what}"
    FAILS=$((FAILS + 1))
  fi
}

# require is check for a step the later checks depend on; a failure stops the run.
require() {
  local before="${FAILS}"
  check "$@"
  [ "${FAILS}" -eq "${before}" ] || abort "the later checks depend on it"
}

abort() {
  echo >&2 "${PASSES} passed, ${FAILS} failed; stopped: $*"
  exit 1
}

# Each container is a host: its own cert, so its own DN, and its own NodeID.
container() { echo "tkfs-shared-$1"; }
cert_of() { case "$1" in a) echo tkfs_host1 ;; b) echo tkfs_host2 ;; esac; }
node_of() { echo "shared-$1"; }
dn_of() { echo "CN=$(cert_of "$1"),O=TK-DEV"; }
valid_host() { [ "${1:-}" = a ] || [ "${1:-}" = b ] || die "${USAGE}"; }

in_c() { docker exec "$(container "$1")" sh -c "$2"; }

check_stack() {
  docker network inspect "${NETWORK}" >/dev/null 2>&1 || die "no network ${NETWORK}; start the gatehouse stack, or set STACK_NETWORK"
  call "${ADMIN_URL}/instances" >/dev/null || die "the gateway's admin API at ${ADMIN_URL} does not answer; is the stack up?"
}

check_certs() {
  local c
  for c in tkfs_host1 tkfs_host2; do
    [ -r "${TKFS_CERTS}/${c}/client.cert.pem" ] || die "no ${c} cert in ${TKFS_CERTS}; run ../certs.sh, or set TKFS_CERTS to a kit's certs dir"
  done
  TKFS_CERTS="$(cd "${TKFS_CERTS}" && pwd -P)"
}

# setup_policy trusts tkfs_ca and allows both DNs. The gateway picks up a newly trusted CA within about 40 seconds;
# gateway_trusts waits for it.
setup_policy() {
  local fp h
  fp="$(openssl x509 -in "${TKFS_CERTS}/tkfs_ca.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr 'A-F' 'a-f')"
  if ! admin GET /ca | jq -e --arg f "${fp}" '.CAs | has($f)' >/dev/null; then
    say "trusting ${TKFS_CERTS}/tkfs_ca.crt as a TKFS CA"
    call -X POST --data-binary @"${TKFS_CERTS}/tkfs_ca.crt" "${ADMIN_URL}/ca" >/dev/null || die "could not add the TKFS CA"
  fi
  for h in a b; do
    call -X PUT "${ADMIN_URL}/acl?dn=$(printf %s "$(dn_of "${h}")" | jq -sRr @uri)" >/dev/null || die "could not allow $(dn_of "${h}")"
  done
}

# gateway_trusts <host> reports whether the data-key listener completes a TLS handshake with that host's cert; an
# empty heartbeat then gets a 400, and a failed handshake curl's 000.
gateway_trusts() {
  local d="/tkfs/certs/$(cert_of "$1")"
  in_c "$1" "[ \"\$(curl -sk -o /dev/null -w '%{http_code}' --cert ${d}/client.cert.pem --key ${d}/client.key.pem -X POST https://${GATEWAY}/api/v1/tkfsdatakey/heartbeat)\" != 000 ]"
}

# build_gocryptfs builds this checkout for the Docker host's Linux into ${STATE}/bin.
build_gocryptfs() {
  local arch
  arch="$(docker version -f '{{.Server.Arch}}')"
  mkdir -p "${STATE}/bin"
  say "building gocryptfs $(cd "${GOCRYPTFS_DIR}" && git rev-parse --short HEAD) for linux/${arch}"
  (cd "${GOCRYPTFS_DIR}" && run env CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" GOFIPS140=v1.0.0 go build -trimpath -o "${STATE}/bin/gocryptfs" .)
}

start_container() {
  local h="$1"
  run docker run -d --name "$(container "${h}")" --hostname "host-${h}" --network "${NETWORK}" \
    --device /dev/fuse --cap-add SYS_ADMIN --cap-add IPC_LOCK --ulimit memlock=-1:-1 --security-opt apparmor:unconfined \
    -v "${VOLUME}:/shared" -v "${STATE}/bin:/tkfs/bin:ro" -v "${TKFS_CERTS}:/tkfs/certs:ro" \
    --entrypoint sleep tkfs-mount:local_dev infinity
  in_c "${h}" "mkdir -p ${MNT}"
}

mounted() { in_c "$1" "grep -q ' ${MNT} fuse' /proc/mounts"; }

# mount_bg starts a container's -sharedstorage mount and waits until it serves, or its process exits.
mount_bg() {
  local h="$1" i
  in_c "${h}" "mkdir -p ${MNT} && : >${LOG}"
  docker exec -d "$(container "${h}")" sh -c "exec ${BIN} -fg ${DEBUG} -sharedstorage -node-id $(node_of "${h}") \
    -gateway-cert-dir /tkfs/certs/$(cert_of "${h}") ${CIPHER} ${MNT} >${LOG} 2>&1"
  for ((i = 0; i < 60; i++)); do
    in_c "${h}" "grep -q 'Filesystem mounted and ready' ${LOG}" && return 0
    sleep 1
    in_c "${h}" "pgrep -x gocryptfs" >/dev/null || break
  done
  in_c "${h}" "tail -5 ${LOG}" >&2 || true
  return 1
}

# umount_wait unmounts and waits for the process, which reports the unmount to the key service on the way out.
# Some hosts deny fusermount3 inside the container, where a plain umount works.
umount_wait() {
  in_c "$1" "fusermount3 -u ${MNT} 2>/dev/null || umount ${MNT} 2>/dev/null; for i in \$(seq 1 80); do pgrep -x gocryptfs >/dev/null || exit 0; sleep 0.25; done; exit 1"
}

# fg_exit runs a foreground mount that should be refused and prints its exit code.
fg_exit() {
  in_c "$1" "mkdir -p $3 && timeout 60 ${BIN} -fg ${DEBUG} -health-check-port=-1 $2 ${CIPHER} $3 >/m/refused.log 2>&1; echo \$?"
}

kek_id() { in_c a "jq -r .KeyID ${CIPHER}/KR/00000"; }
# head_idx is the newest key-ring index.
head_idx() { in_c a "ls ${CIPHER}/KR | grep -cE '^[0-9]{5}\$'" | awk '{print $1 - 1}'; }

records() { admin GET /instances | jq -c --arg k "${KEK}" '[.[] | select(.KekID == $k)]'; }
record() { records | jq -ce --arg n "$(node_of "$1")" '[.[] | select(.NodeID == $n)] | max_by(.LastMounted)'; }

# write_new <host> <name> <content> writes a new file in the mount's root and prints the cipher name it added,
# found by listing the cipherdir before and after.
write_new() {
  in_c "$1" "cd ${CIPHER} && ls -1 >/m/before && printf %s '$3' >${MNT}/$2 && ls -1 | comm -13 /m/before -"
}

# block_idx <host> <cipher name> prints the key-ring index stamped on the first content block of a root file.
block_idx() { in_c "$1" "od -An -tu1 -j18 -N2 ${CIPHER}/$2" | awk '{print $1 * 256 + $2}'; }

content_is() { [ "$(in_c "$1" "cat ${MNT}/$2" 2>/dev/null)" = "$3" ]; }
both_read() { content_is a "$1" "$2" && content_is b "$1" "$2"; }
listing_is() { [ "$(in_c "$1" "ls ${MNT}/$2 | tr '\n' ' '" 2>/dev/null)" = "$3" ]; }

# latest_records prints a's and b's latest records, keyed by host.
latest_records() { jq -cn --argjson a "$(record a)" --argjson b "$(record b)" '{a: $a, b: $b}'; }

# unmounts_recorded <records from before> checks that both records' LastUnmounted moved.
unmounts_recorded() {
  jq -en --argjson old "$1" --argjson new "$(latest_records)" \
    '$new.a.LastUnmounted != $old.a.LastUnmounted and $new.b.LastUnmounted != $old.b.LastUnmounted'
}

# parallel_writes has both mounts write files at once, then each checks the other's by checksum. Each writer stops at
# its first failed write and hashes its files by name, so a missing or unreadable file fails it.
parallel_writes() {
  local h p rc=0 pids=()
  in_c a "mkdir -p ${MNT}/par-${RUN}" || return 1
  for h in a b; do
    in_c "${h}" "set -e; rm -f /m/sums; cd ${MNT}/par-${RUN}; for i in \$(seq 1 25); do head -c 70000 /dev/urandom >${h}-\$i; done
      for i in \$(seq 1 25); do sha256sum ${h}-\$i; done >/m/sums" &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "${p}" || rc=1; done
  [ "${rc}" -eq 0 ] || return 1
  docker exec "$(container a)" cat /m/sums | docker exec -i "$(container b)" sh -c "cd ${MNT}/par-${RUN} && sha256sum -c --quiet -" &&
    docker exec "$(container b)" cat /m/sums | docker exec -i "$(container a)" sh -c "cd ${MNT}/par-${RUN} && sha256sum -c --quiet -"
}

block_b() { admin POST /block "{\"NodeID\":\"$(node_of b)\",\"Reason\":\"sharedstorage.sh test\"}" >/dev/null; }
unblock_b() { admin DELETE "/block?nodeID=$(node_of b)" >/dev/null; }

up() {
  need docker go jq openssl curl
  check_stack
  check_certs
  if ! docker image inspect tkfs-mount:local_dev >/dev/null 2>&1; then
    say "building the tkfs-mount:local_dev image with ../build.sh"
    "${HERE}/../build.sh"
  fi
  setup_policy
  build_gocryptfs
  down_quiet
  say "making a fresh filesystem on the ${VOLUME} volume"
  run docker volume create "${VOLUME}"
  start_container a
  start_container b
  wait_for 90 gateway_trusts a || die "the gateway's data-key listener refuses $(cert_of a); is ${TKFS_CERTS}/tkfs_ca.crt trusted?"
  in_c a "mkdir -p ${CIPHER} && ${BIN} -init -gateway-host ${GATEWAY} -node-id $(node_of a) -mock-aws ${CIPHER} >/m/init.log 2>&1" ||
    { in_c a "cat /m/init.log" >&2; die "init failed"; }
  for h in a b; do
    say "mounting in $(container "${h}") as $(cert_of "${h}"), NodeID $(node_of "${h}")"
    mount_bg "${h}" || die "the mount in $(container "${h}") did not come up; its log is above"
  done
  say "up; run ./sharedstorage.sh test"
}

down_quiet() {
  docker rm -f "$(container a)" "$(container b)" >/dev/null 2>&1 || true
  docker volume rm "${VOLUME}" >/dev/null 2>&1 || true
}

shared_test() {
  local h ra rb idx next name_a name_c name_d before
  RUN="$(date +%s)"
  # A run stopped between block and unblock leaves b blocked.
  unblock_b 2>/dev/null || true
  for h in a b; do
    mounted "${h}" || mount_bg "${h}" || abort "the mount in $(container "${h}") does not come up; run up"
  done
  KEK="$(kek_id)" || abort "could not read the KekID from the key ring"
  idx="$(head_idx)"

  require "a serves the cipherdir" mounted a
  require "b serves it too" mounted b

  ra="$(record a)" || abort "the key service has no record of a's mount"
  rb="$(record b)" || abort "the key service has no record of b's mount"
  check "the key service records a and b as two instances of one KEK" \
    jq -en --argjson a "${ra}" --argjson b "${rb}" '$a.ID != $b.ID and $a.KekID == $b.KekID'
  # keep stores DNs sanitized: upper case, ';' between RDNs.
  check "each record names its mount's DN" \
    jq -en --argjson a "${ra}" --argjson b "${rb}" --arg da "$(dn_of a)" --arg db "$(dn_of b)" \
    'def norm: ascii_upcase | gsub(";"; ","); ($a.DN | norm) == ($da | norm) and ($b.DN | norm) == ($db | norm)'
  check "both records say shared storage (needs the Phase 3.5 gateway and keep)" \
    jq -en --argjson a "${ra}" --argjson b "${rb}" '$a.SharedStorage == true and $b.SharedStorage == true'

  name_a="$(write_new a "a-${RUN}" "from a")" || abort "a could not write"
  # Before b's append, which re-encrypts the block under b's index.
  check "a writes under the key-ring head, index ${idx}" [ "$(block_idx a "${name_a}")" = "${idx}" ]
  check "b reads a file a wrote" content_is b "a-${RUN}" "from a"
  in_c b "printf %s 'from b' >${MNT}/b-${RUN}" || abort "b could not write"
  check "a reads a file b wrote" content_is a "b-${RUN}" "from b"
  in_c b "printf %s ', then b' >>${MNT}/a-${RUN}" || abort "b could not append"
  check "a reads b's append to a's file" content_is a "a-${RUN}" "from a, then b"
  in_c a "mkdir ${MNT}/d-${RUN} && : >${MNT}/d-${RUN}/x" || abort "a could not make a directory"
  in_c b "touch ${MNT}/d-${RUN}/y" || abort "b could not write in a's directory"
  check "a lists b's file in a's directory" listing_is a "d-${RUN}" "x y "
  check "25 files each, written by a and b at once, read back on the other" parallel_writes

  check "a mount without -sharedstorage next to them exits 32" \
    [ "$(fg_exit a "-node-id shared-x -gateway-cert-dir /tkfs/certs/$(cert_of a)" /m/excl)" = 32 ]
  check "a -sharedstorage mount in b using a's NodeID exits 37" \
    [ "$(fg_exit b "-sharedstorage -node-id $(node_of a) -gateway-cert-dir /tkfs/certs/$(cert_of b)" /m/dup)" = 37 ]
  check "a and b still serve after them" both_read "a-${RUN}" "from a, then b"

  next=$((idx + 1))
  admin POST "/instance/${KEK}/$(jq -r .ID <<<"${ra}")/rekey" >/dev/null || abort "the rekey request failed"
  umount_wait a || abort "a did not unmount"
  require "a remounts after a rekey request" mount_bg a
  check "a rotates to index ${next} before it serves" in_c a "grep -q 'Rotated to key-ring index ${next}' ${LOG}"
  check "a's record shows index ${next}" jq -e --argjson i "${next}" '.KeyIdx == $i' <<<"$(record a)"
  name_d="$(write_new a "d2-${RUN}" "a after the rekey")" || abort "a could not write after the rekey"
  check "a writes under the index it rotated to" [ "$(block_idx a "${name_d}")" = "${next}" ]
  check "b learns index ${next} within 30 seconds, without a remount" \
    wait_for 30 in_c b "grep -q 'Writing under key-ring index ${next}, published by another mount' ${LOG}"
  name_c="$(write_new b "c-${RUN}" "after the rekey")" || abort "b could not write after the rekey"
  check "b writes under the key it learned" [ "$(block_idx b "${name_c}")" = "${next}" ]
  check "a reads b's file written under the new key" content_is a "c-${RUN}" "after the rekey"
  check "files from before the rekey still read on both" both_read "a-${RUN}" "from a, then b"
  in_c b "mkdir ${MNT}/e-${RUN} && printf %s e >${MNT}/e-${RUN}/f" || abort "b could not make a directory after the rekey"
  check "a reads a directory b made under the new key" content_is a "e-${RUN}/f" e

  block_b || abort "the block request failed"
  umount_wait b || abort "b did not unmount"
  check "with b's NodeID blocked, b's mount exits 33" \
    [ "$(fg_exit b "-sharedstorage -node-id $(node_of b) -gateway-cert-dir /tkfs/certs/$(cert_of b)" ${MNT})" = 33 ]
  umount_wait a || abort "a did not unmount"
  check "a still mounts while b is blocked" mount_bg a
  unblock_b || abort "the unblock request failed"
  require "after unblocking, b mounts again" mount_bg b
  check "b reads everything back" content_is b "c-${RUN}" "after the rekey"

  before="$(latest_records)" || abort "the key service lost a record"
  umount_wait a || abort "a did not unmount"
  umount_wait b || abort "b did not unmount"
  check "both records show the unmount" unmounts_recorded "${before}"
  check "fsck finds no errors" in_c a "${BIN} -fsck -gateway-cert-dir /tkfs/certs/$(cert_of a) ${CIPHER} >/m/fsck.log 2>&1"
  for h in a b; do
    mount_bg "${h}" || abort "the mount in $(container "${h}") did not come back"
  done

  echo "a and b stay mounted at ${MNT} in $(container a) and $(container b); KekID ${KEK}."
  echo "${PASSES} passed, ${FAILS} failed"
  [ "${FAILS}" -eq 0 ] || exit 1
}

case "${1:-}" in
  "" | -h | -help | --help | help) usage ;;
  up) up ;;
  test)
    need docker jq curl
    check_stack
    shared_test
    ;;
  admin)
    shift
    [ $# -ge 2 ] || die "${USAGE}"
    admin "$@"
    echo
    ;;
  shell)
    valid_host "${2:-}"
    exec docker exec -it "$(container "$2")" sh
    ;;
  logs)
    valid_host "${2:-}"
    in_c "$2" "cat ${LOG}"
    ;;
  down)
    down_quiet
    say "removed both containers and the ${VOLUME} volume; keep holds the KEK and instance records until the stack goes down"
    ;;
  *) die "${USAGE}" ;;
esac
