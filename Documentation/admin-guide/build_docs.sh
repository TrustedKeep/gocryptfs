#!/usr/bin/env bash

set -euo pipefail

#run script from the documentation directory
SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
cd "${SCRIPT_DIR}" || exit 1

VERSION="$(jq -r .tkfs.version ../../version.json)"
DATE_STRING=$(date "+%B %d, %Y")
LABEL="v$VERSION"
S3_BUCKET="trustedkeep-distribution"
# Only a clean checkout of this version's tag publishes as the release, as for the packages.
S3_PREFIX="rc/tkfsv2/${LABEL}/docs"
if [[ "$(git describe --tags --exact-match 2>/dev/null)" == *"-tk${VERSION}" && -z "$(git status --porcelain)" ]]; then
  S3_PREFIX="tkfsv2/${LABEL}/docs"
fi

#markdown to pdf
md2pdf() {
  echo "Building PDF"
  # pandoc/extra has no arm64 image.
  docker run --rm --platform linux/amd64 \
    -v "${PWD}:/data" \
    -w /data/md \
    -u "$(id -u):$(id -g)" pandoc/extra:3.9 \
    --syntax-highlighting=idiomatic \
    --template eisvogel \
    --toc \
    -V block-headings \
    --metadata "header-right=TKFS ${LABEL}" \
    --metadata "date=${DATE_STRING}" \
    -s "${1}" \
    -o "../dist/pdf/${2}"
}

mkdir -p dist/pdf

#sync to s3
syncs3() {
  aws s3 sync "dist/pdf/" "s3://${S3_BUCKET}/${S3_PREFIX}"
}

#convert
md2pdf "ug_tkfs.md" "TKFS Administrator Guide.pdf"

if [[ "${1:-}" == "-push" ]]; then
  syncs3
fi

echo "complete"
