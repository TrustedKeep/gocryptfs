# Shared by search-on-nexus.sh and search-on-keep.sh, which source it: builds gocryptfs, search and trogdor from your
# checkouts and runs search, with its TKFS -search index mount, in a container. See README.md.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
GOCRYPTFS_DIR="$(cd "${HERE}/../.." && pwd -P)"
TK_SRC="$(echo "${GOPATH:-$(go env GOPATH 2>/dev/null || echo "${HOME}/go")}" | cut -d: -f1)/src/github.com/TrustedKeep"
# TrustedSearch's repo is named lizard.
SEARCH_DIR="${SEARCH_DIR:-${TK_SRC}/lizard}"
INSTALL=/usr/local/trustedsearch
# search's shutdown signals every process named gocryptfs, so the test mount runs a copy under another name.
MANUAL=/usr/local/bin/tkfs-manual
MANUAL_DIR=/m/manual
MANUAL_PORT=8011
UNSET_TIME=0001-01-01T00:00:00Z
PASSES=0
FAILS=0

say() { echo "== $*"; }
die() { echo >&2 "error: $*"; exit 1; }
# usage prints the header comment of the script that sources this.
usage() { awk 'NR > 2 && /^#/ { sub(/^# ?/, ""); print; next } NR > 2 { exit }' "${BASH_SOURCE[1]}"; }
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

check_openssl() {
  openssl version | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9])' || die "OpenSSL 3 or later is required (macOS's LibreSSL is not)"
}

docker_goarch() { docker version -f '{{.Server.Arch}}'; }

in_search() { docker exec "${SEARCH}" sh -c "$1"; }

# build_clients builds gocryptfs, search and trogdor for the Docker host's Linux into ${STATE}/bin.
build_clients() {
  local arch private
  arch="$(docker_goarch)"
  [ -d "${SEARCH_DIR}" ] || die "no search checkout at ${SEARCH_DIR}; set SEARCH_DIR"
  private="$(go env GOPRIVATE)"
  case ",${private}," in
    *,github.com/TrustedKeep,*) ;;
    *) export GOPRIVATE="${private:+${private},}github.com/TrustedKeep" ;;
  esac
  mkdir -p "${STATE}/bin"
  say "building gocryptfs $(cd "${GOCRYPTFS_DIR}" && git rev-parse --short HEAD) and search $(cd "${SEARCH_DIR}" && git rev-parse --short HEAD) for linux/${arch}"
  (cd "${GOCRYPTFS_DIR}" && run env CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" GOFIPS140=v1.0.0 go build -trimpath -o "${STATE}/bin/gocryptfs" .)
  (cd "${SEARCH_DIR}" && run env CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" GOFIPS140=v1.0.0 go build -trimpath -o "${STATE}/bin/tksearch" .)
  build_trogdor "${arch}"
}

# build_trogdor builds trogdor at the version search's go.mod requires, in a scratch module.
build_trogdor() {
  local v mod="${STATE}/trogdor-build"
  v="$(cd "${SEARCH_DIR}" && go list -m -f '{{.Version}}' github.com/TrustedKeep/trogdor)"
  [ -x "${STATE}/bin/trogdor" ] && [ "$(cat "${STATE}/trogdor.version" 2>/dev/null)" = "${v}" ] && return 0
  say "building trogdor ${v}"
  mkdir -p "${mod}"
  (cd "${mod}" && { [ -f go.mod ] || run go mod init trogdor-build; } &&
    run go get "github.com/TrustedKeep/trogdor/trogdor@${v}" &&
    run env CGO_ENABLED=0 GOOS=linux GOARCH="$1" GOFIPS140=v1.0.0 go build -trimpath -o "${STATE}/bin/trogdor" github.com/TrustedKeep/trogdor/trogdor)
  echo "${v}" >"${STATE}/trogdor.version"
}

# start_search runs a fresh search container on ${NETWORK} with FUSE and a tmpfs ramdisk. search is not PID 1, so
# restarting it keeps the container and the ramdisk.
start_search() {
  if ! docker image inspect tkfs-mount:local_dev >/dev/null 2>&1; then
    say "building the tkfs-mount:local_dev image with ../build.sh"
    "${HERE}/../build.sh"
  fi
  docker rm -f "${SEARCH}" >/dev/null 2>&1 || true
  say "starting search in ${SEARCH}"
  run docker run -d --name "${SEARCH}" --hostname search --network "${NETWORK}" \
    --device /dev/fuse --cap-add SYS_ADMIN --cap-add IPC_LOCK --ulimit memlock=-1:-1 --security-opt apparmor:unconfined \
    --tmpfs "${INSTALL}/ramdisk:mode=0700" -v "${STATE}/bin:${INSTALL}/bin:ro" -v "${STATE}/machine-id:/etc/machine-id:ro" \
    --entrypoint sleep tkfs-mount:local_dev infinity
  run_search
  wait_for 120 docker exec "${SEARCH}" curl -sk -o /dev/null https://localhost:8887/ || search_died "its bootstrap server"
}

run_search() {
  in_search ": >/var/log/tksearch.log"
  docker exec -d "${SEARCH}" sh -c "exec ${INSTALL}/bin/tksearch -install-dir ${INSTALL} >>/var/log/tksearch.log 2>&1"
}

search_died() {
  in_search "tail -15 /var/log/tksearch.log" >&2 || true
  die "search did not reach $1; its log is above"
}

# bootstrap_search PUTs the bootstrap config read from stdin, then waits for search's index mount.
bootstrap_search() {
  say "bootstrapping search"
  run docker exec -i "${SEARCH}" curl --fail-with-body -sk -u 'tksadmin:TrustedSearch123!' -X PUT \
    https://localhost:8887/bootstrap --data-binary @-
  wait_search
}

wait_search() {
  wait_for "${SEARCH_WAIT:-180}" docker exec "${SEARCH}" grep -q 'TKFS initialized and ready' /var/log/tksearch.log || search_died "its TKFS index mount"
  in_search "jq -rR 'fromjson? | .msg // empty | select(test(\"Loaded TrustedSearch|Filesystem mounted\"))' /var/log/tksearch.log | tail -2"
}

show_ramdisk() {
  in_search "cd ${INSTALL}/ramdisk && for f in gw.provider gw.namespace gw.hosts.json; do [ -f \$f ] && echo \"\$f: \$(cat \$f)\"; done; [ -s gw.token ] && echo \"gw.token: \$(wc -c <gw.token) bytes\"; true"
}

# index_node prints the NodeID of search's index filesystem.
index_node() { in_search "jq -r .NodeID ${INSTALL}/data/idxcipher/gocryptfs.conf"; }

mounted() { in_search "grep -q ' $1 fuse' /proc/mounts"; }

# record <NodeID> prints the instance's latest record from the provider's instances list, and fails when it has none.
record() { instances | jq -ce --arg n "$1" '[.[] | select(.NodeID == $n)] | max_by(.LastMounted)'; }

has_mounted() { instances | jq -e --arg n "$1" --arg z "${UNSET_TIME}" 'any(.[]; .NodeID == $n and .LastMounted != $z)'; }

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

# manual_mount <NodeID> inits the test filesystem on first use, then mounts it in the background until it serves.
manual_mount() {
  local d="${MANUAL_DIR}"
  in_search "mkdir -p ${d}/cipher ${d}/mnt && { [ -f ${d}/cipher/gocryptfs.conf ] || ${MANUAL} -init -search -node-id $1 ${d}/cipher >${d}/init.log 2>&1; } && : >${d}/mount.log" || return 1
  docker exec -d "${SEARCH}" sh -c "exec ${MANUAL} -fg -health-check-port ${MANUAL_PORT} ${d}/cipher ${d}/mnt >${d}/mount.log 2>&1"
  wait_for 60 docker exec "${SEARCH}" grep -q 'Filesystem mounted and ready' "${d}/mount.log"
}

# manual_umount unmounts the test filesystem and waits for its process, which sends the unmount heartbeat on the way
# out. The bracket keeps pgrep's pattern from matching this shell's own command line.
manual_umount() {
  in_search "fusermount3 -u ${MANUAL_DIR}/mnt 2>/dev/null || umount ${MANUAL_DIR}/mnt 2>/dev/null; for i in \$(seq 1 40); do pgrep -f '[t]kfs-manual .*${MANUAL_DIR}/' >/dev/null || exit 0; sleep 0.25; done; exit 1"
}

# blocked_exit runs a foreground mount that should be refused and prints its exit code.
blocked_exit() {
  in_search "timeout 60 ${MANUAL} -fg -health-check-port ${MANUAL_PORT} ${MANUAL_DIR}/cipher ${MANUAL_DIR}/mnt >${MANUAL_DIR}/blocked.log 2>&1; echo \$?"
}

# search_test runs the end-to-end checks. The provider script defines instances, rekey, block and unblock against its
# key service's admin API. Each search container's test filesystem has its own NodeID, so earlier runs' records,
# which the key service keeps, never match.
search_test() {
  local node idx_node probe got before rec kek id idx
  node="manual-$(docker inspect -f '{{.Id}}' "${SEARCH}" | cut -c1-12)"
  probe="probe-$(date +%s)"
  idx_node="$(index_node)" || abort "could not read the NodeID of search's index"

  require "search's TKFS index is mounted" mounted "${INSTALL}/data/index"
  check "the key service recorded search's index mount" has_mounted "${idx_node}"

  # A run stopped between block and unblock leaves the test mount blocked.
  unblock "${node}" >/dev/null 2>&1 || true
  manual_umount || true
  in_search "cp -f ${INSTALL}/bin/gocryptfs ${MANUAL}" || abort "could not copy gocryptfs in ${SEARCH}"
  require "a second -search mount serves" manual_mount "${node}"
  in_search "echo ${probe} >${MANUAL_DIR}/mnt/probe" || abort "could not write to the test mount"
  before="$(record "${node}")" || abort "the key service has no record of the test mount"
  manual_umount || abort "the test mount did not unmount"
  require "it remounts" manual_mount "${node}"
  got="$(in_search "cat ${MANUAL_DIR}/mnt/probe" 2>/dev/null || true)"
  check "the remount reads the file back, so unwrap went through the key service" [ "${got}" = "${probe}" ]
  rec="$(record "${node}")" || abort "the key service has no record of the test mount"
  check "the key service recorded the unmount and the remount" \
    jq -e --argjson b "${before}" '.LastUnmounted != $b.LastUnmounted and .LastMounted != $b.LastMounted' <<<"${rec}"

  kek="$(jq -r .KekID <<<"${rec}")"
  id="$(jq -r .ID <<<"${rec}")"
  idx="$(jq -r .KeyIdx <<<"${rec}")"
  rekey "${kek}" "${id}" || abort "the rekey request failed"
  manual_umount || abort "the test mount did not unmount"
  require "it remounts after a rekey request" manual_mount "${node}"
  check "the rekey rotates before the mount serves" in_search "grep -q 'Rotated to key-ring index $((idx + 1))' ${MANUAL_DIR}/mount.log"
  check "the record shows the new key-ring index" jq -e --argjson i "$((idx + 1))" '.KeyIdx == $i' <<<"$(record "${node}")"
  got="$(in_search "cat ${MANUAL_DIR}/mnt/probe" 2>/dev/null || true)"
  check "files written under the old key still read" [ "${got}" = "${probe}" ]

  block "${node}" || abort "the block request failed"
  manual_umount || abort "the test mount did not unmount"
  check "a blocked instance's mount exits 33" [ "$(blocked_exit)" = 33 ]
  unblock "${node}" || abort "the unblock request failed"
  require "after unblocking, it mounts again" manual_mount "${node}"

  in_search "echo ${probe} >${INSTALL}/data/index/.search-test-probe" || abort "could not write to search's index"
  in_search "pkill -TERM -x tksearch; for i in \$(seq 1 120); do
      if ! pgrep -x tksearch >/dev/null && ! grep -q ' ${INSTALL}/data/index fuse' /proc/mounts; then exit 0; fi
      sleep 0.5
    done; exit 1" || abort "search did not stop and unmount its index"
  run_search
  require "search restarts and remounts its index" wait_for 180 docker exec "${SEARCH}" grep -q 'TKFS initialized and ready' /var/log/tksearch.log
  got="$(in_search "cat ${INSTALL}/data/index/.search-test-probe" 2>/dev/null || true)"
  check "search's index reads back after the restart" [ "${got}" = "${probe}" ]

  echo "The test mount, NodeID ${node}, stays mounted at ${MANUAL_DIR}/mnt in ${SEARCH}."
  echo "${PASSES} passed, ${FAILS} failed"
  [ "${FAILS}" -eq 0 ] || exit 1
}
