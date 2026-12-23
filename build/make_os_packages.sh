#!/usr/bin/env bash
#
# Generate OS packages (rpm and deb) from the image docker/build_images.sh builds.
# Resulting packages will reside in a top-level "output" directory.
#
# To generate packages:
#   ./make_os_packages.sh
#
# To generate packages for a non-native architecture:
#   TARGETARCH=arm64 ./make_os_packages.sh
#
# To upload, -push packages and uploads; -upload-only uploads what an earlier run packaged from the same image:
#   ./make_os_packages.sh -push
#   ./make_os_packages.sh -upload-only
#

set -euo pipefail

fail() {
  echo >&2 "FATAL: $*" && exit 1
}

SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
cd "${SCRIPT_DIR}/../" || fail ""

PUSH=false
UPLOAD_ONLY=false
for arg in "$@"; do
  case "${arg}" in
  -push | --push)
    PUSH=true
    ;;
  -upload-only | --upload-only)
    UPLOAD_ONLY=true
    ;;
  esac
done

TARGETARCH="${TARGETARCH:-$(go env GOARCH)}"
PLATFORM="linux/${TARGETARCH}"
case "${TARGETARCH}" in
amd64) RPM_ARCH=x86_64 ;;
arm64) RPM_ARCH=aarch64 ;;
*) fail "unsupported TARGETARCH: ${TARGETARCH} (amd64 or arm64)" ;;
esac

# Find the container we'll be pulling executables from. build_images.sh's stderr is shown only if it fails.
print_err="$(mktemp)"
if ! img="$(./docker/build_images.sh --print base 2>"${print_err}" | jq -r '.target.base.tags[0]')"; then
  cat "${print_err}" >&2
  rm -f "${print_err}"
  fail "could not look up which image to package"
fi
rm -f "${print_err}"

# Package only an image built from HEAD: the local one if it was, else ECR's if that one was.
image_revision() {
  docker image inspect --format='{{index .Config.Labels "org.opencontainers.image.revision"}}' "${img}" 2>/dev/null || true
}
HEAD_REVISION="$(git rev-parse HEAD)"
if [[ "$(image_revision)" != "${HEAD_REVISION}" ]]; then
  docker pull --platform "${PLATFORM}" "${img}" || true
  [[ "$(image_revision)" = "${HEAD_REVISION}" ]] ||
    fail "${img} was not built from the checked-out commit (${HEAD_REVISION:0:12}): run 'make ${TARGETARCH%64}_image' first"
fi

# Use the container's labels.
VERSION="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -re '.["com.trustedkeep.version"] // error("missing required label: com.trustedkeep.version")')"
BUILD_DATE="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -re '.["org.opencontainers.image.created"] // error("missing required label: org.opencontainers.image.created")')"
GIT_VERSION="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -re '.["org.opencontainers.image.revision"] // error("missing required label: org.opencontainers.image.revision")')"
# Missing release label => treat as release candidate
RELEASE="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -r '.["com.trustedkeep.release"] // "1"')"
# Missing debug label => treat as debug
DEBUG="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -r '.["com.trustedkeep.debug"] // "true"')"
# Missing dirty label => treat as dirty
DIRTY="$(docker image inspect --format='{{json .Config.Labels}}' "${img}" | jq -r '.["com.trustedkeep.dirty"] // "true"')"
if [[ "${PUSH}" = true || "${UPLOAD_ONLY}" = true ]]; then
  [[ "${DEBUG}" = false ]] || fail "refusing to upload ${img}: it is a debug build (rebuild it with DEBUG_BUILD=false)"
  [[ "${DIRTY}" = false ]] ||
    fail "refusing to upload ${img}: it was built from uncommitted or untracked changes (commit or remove them, then rebuild)"
fi
# For non tagged commits, clearly mark the OS package as a release candidate
IS_RC=false
if [[ "${RELEASE}" != "0" ]]; then
  IS_RC=true
  # '~' is the universal character that allows a release candidate to always sort
  # semantically older than a final package across rpm and deb: '2.0.0-0~rc.20260213T012744Z.328e4f352699' < '2.0.0-0'
  # Use BUILD_DATE as an incrementally increasing value and append the 12-char git sha
  RELEASE="0~rc.${BUILD_DATE//[:-]/}.${GIT_VERSION:0:12}"
fi
# deb cannot have leading 'v'
VERSION="${VERSION#v}"
IMAGE_ID="$(docker image inspect --format='{{.Id}}' "${img}")"
# Records which image packaged this architecture's files in output/.
IMAGE_ID_FILE="./output/.image-${TARGETARCH}"

# Uploads exactly the files this image packaged for TARGETARCH.
upload() {
  [[ "$(cat "${IMAGE_ID_FILE}" 2>/dev/null)" = "${IMAGE_ID}" ]] ||
    fail "output/ holds no ${TARGETARCH} packages from ${img}: package it first, without -upload-only"
  local rpm="./output/trustedkeep-tkfsv2-${VERSION}-${RELEASE}.${RPM_ARCH}.rpm"
  local deb="./output/trustedkeep-tkfsv2_${VERSION}-${RELEASE}_${TARGETARCH}.deb"
  local sbom="./output/sbom/TKFS-${VERSION}-${TARGETARCH}-cyclonedx.json"
  local f
  for f in "${rpm}" "${deb}" "${sbom}"; do
    [[ -f "${f}" ]] || fail "${f} is missing: package ${img} again, without -upload-only"
  done

  local S3_BUCKET="trustedkeep-distribution" S3_PREFIX SBOM_PREFIX
  if "${IS_RC}"; then
    S3_PREFIX="rc/tkfsv2/v${VERSION}/bin"
  else
    S3_PREFIX="tkfsv2/v${VERSION}/bin"
  fi
  # The SBOM goes to a sibling prefix rather than alongside the binaries.
  # `tools release` signs it there.
  SBOM_PREFIX="${S3_PREFIX%/bin}/sbom"

  aws s3 cp "${rpm}" "s3://${S3_BUCKET}/${S3_PREFIX}/"
  aws s3 cp "${deb}" "s3://${S3_BUCKET}/${S3_PREFIX}/"
  aws s3 cp "${sbom}" "s3://${S3_BUCKET}/${SBOM_PREFIX}/"
}

if [[ "${UPLOAD_ONLY}" = true ]]; then
  upload
  exit 0
fi

# Only this architecture's files are replaced, so output/ can hold both.
mkdir -p ./output/sbom
rm -f "${IMAGE_ID_FILE}" ./output/*."${RPM_ARCH}".rpm ./output/*_"${TARGETARCH}".deb \
  ./output/sbom/*-"${TARGETARCH}"-cyclonedx.json

cat <<EOF >&2
Generating OS packages for trustedkeep-tkfsv2:
  Using container image: ${img}
  Package version: ${VERSION}-${RELEASE}
EOF

ownership="$(id -u):$(id -g)"

# The SBOM ships inside the image, so it is extracted from the same image the packages
# are built from.
sbom_id="$(docker create --platform "${PLATFORM}" "${img}")"
trap 'docker rm -v "${sbom_id}" >/dev/null 2>&1' EXIT
docker cp "${sbom_id}:/opt/tkfsv2/sbom/." ./output/sbom/
chown -R "${ownership}" ./output/sbom

# nfpm assembles the shipped packages, so its version is pinned and its .deb must match goreleaser's
# published checksum (https://github.com/goreleaser/nfpm/releases/download/v<version>/checksums.txt).
NFPM_VERSION=2.49.2
case "${TARGETARCH}" in
amd64) NFPM_SHA256=e0bdebb4da741c4aa36a807543769fef350f0c9c444e4838b57477162af75456 ;;
arm64) NFPM_SHA256=d6ea210a9bb2807674e260229d20d8132ea43b355b97705517b1732334bcbdba ;;
esac
NFPM_DEB="nfpm_${NFPM_VERSION}_${TARGETARCH}.deb"

docker run --rm --platform "${PLATFORM}" \
  -v ./build:/build:ro \
  -v ./output:/output \
  -e DEBIAN_FRONTEND="noninteractive" \
  --entrypoint bash \
  "${img}" -ec "
    echo 'deb [trusted=yes] https://repo.goreleaser.com/apt/ /' >/etc/apt/sources.list.d/goreleaser.list
    apt-get update -y
    (cd /tmp && apt-get download nfpm=${NFPM_VERSION} &&
      echo '${NFPM_SHA256}  ${NFPM_DEB}' | sha256sum -c - && dpkg -i ${NFPM_DEB})
    # Mark all files with a mod time of BUILD_DATE - https://reproducible-builds.org/docs/source-date-epoch/
    export SOURCE_DATE_EPOCH=\$(date -d ${BUILD_DATE} +%s)
    for t in deb rpm; do
      TARGETARCH=${TARGETARCH} VERSION=${VERSION} RELEASE=${RELEASE} nfpm pkg \
        --config /build/nfpm.yaml --target /output --packager \${t}
    done
    chown -R ${ownership} /output"
echo "${IMAGE_ID}" >"${IMAGE_ID_FILE}"

if [[ "${PUSH}" = true ]]; then
  upload
fi
