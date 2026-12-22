#!/usr/bin/env bash
#
# Builds the TKFS product image, the one build/make_os_packages.sh packages, for the checked out git ref.
# docker/build.sh builds the mount kit's image instead.
#
#   On a tag, PRODUCT_VERSION is "v" + the TKFS version in version.json, and the tag must end in
#   "-tk" + that version, after the gocryptfs version it is based on:
#      $ git tag v2.6.1-tk2.0.0
#      $ ./docker/build_images.sh --print base 2>/dev/null | jq -r '.target.base.tags[0]'
#      824638282610.dkr.ecr.us-east-1.amazonaws.com/trustedkeep/tkfs:v2.0.0
#
#   Otherwise PRODUCT_VERSION is the current branch name:
#      $ ./docker/build_images.sh --print base 2>/dev/null | jq -r '.target.base.tags[0]'
#      824638282610.dkr.ecr.us-east-1.amazonaws.com/trustedkeep/tkfs:feature_tkfs-v2-rpm
#
# See docker-bake.hcl for the image labels.
#

set -euo pipefail

SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
cd "${SCRIPT_DIR}/../" || exit 1

fail() {
  echo >&2 "FATAL: $*" && exit 1
}

TK_VERSION="$(jq -re '.tkfs.version' version.json)"
# Untracked files count: they are in the build context.
GIT_DIRTY=false
[[ -z "$(git status --porcelain)" ]] || GIT_DIRTY=true
if git describe --tags --exact-match &>/dev/null; then
  GIT_TAG="$(git describe --tags --exact-match)"
  if [[ "${GIT_TAG}" != *"-tk${TK_VERSION}" ]]; then
    fail "git tag (${GIT_TAG}) doesn't name the committed TKFS version (${TK_VERSION}): tag it v<gocryptfs version>-tk${TK_VERSION}"
  fi
  if "${GIT_DIRTY}"; then
    fail "the working tree differs from ${GIT_TAG}: commit, stash or remove the changes before building a release"
  fi
  PRODUCT_VERSION="v${TK_VERSION}"
  BINARY_VERSION="v${TK_VERSION}"
else
  PRODUCT_VERSION="$(git rev-parse --abbrev-ref HEAD | sed -E 's#[^0-9A-Za-z_.-]+#_#g' | cut -c1-128)"
  BINARY_VERSION="v${TK_VERSION}-rc.$(git rev-parse --short=12 HEAD)"
  "${GIT_DIRTY}" && BINARY_VERSION+="-dirty"
fi
NEAREST_TAG="$(git describe --tags --no-abbrev --no-long --no-dirty HEAD)"
TK_RELEASE="$(git rev-list --count "${NEAREST_TAG}..HEAD")"
GIT_VERSION="$(git rev-parse HEAD)"
export PRODUCT_VERSION GIT_VERSION BINARY_VERSION GIT_DIRTY TK_VERSION TK_RELEASE

# The builder image is tagged with go.mod's major.minor.
GO_VERSION="${GO_VERSION:-$(grep -Eo -m1 '^go +[0-9]+[.][0-9]+' go.mod | awk '{print $2}')}"
export GO_VERSION

# We don't need auth to print bake options
AUTH=""
if [[ ! "$*" =~ --print ]]; then
  if [[ -n "${GH_TOKEN:-}" ]]; then
    echo >&2 "Using GH_TOKEN for git auth"
    AUTH="--set=*.secrets=id=GH_TOKEN"
  elif ssh-add -l &>/dev/null; then
    echo >&2 "Using SSH Agent for git auth"
    AUTH="--set=*.ssh=default --allow=ssh"
  else
    fail "No SSH agent or GITHUB access token found"
  fi
fi

cat <<EOF >&2
Building TKFS (${TK_VERSION}) image:
  Git ref: ${PRODUCT_VERSION}
  Git commit: ${GIT_VERSION}
EOF
# shellcheck disable=SC2086
docker buildx bake --file ./docker/docker-bake.hcl --load ${AUTH} "$@"
