#!/usr/bin/env bash

set -euo pipefail


#run script from the documentation directory
SCRIPT_DIR="$(dirname "$(realpath "${BASH_SOURCE[0]}")")"
cd "${SCRIPT_DIR}" || exit 1

#Use ECR image by default
IMAGE_URI="${IMAGE_URI:-824638282610.dkr.ecr.us-east-1.amazonaws.com/trustedkeep/builder-docs:latest}"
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
md2pdf(){

    echo "Building PDF"
    docker run --rm --platform linux/amd64 \
        -v "${PWD}/md":/data \
        -v "${PWD}/dist/pdf":/dist \
        "${IMAGE_URI}" \
        "$@"
}

mkdir -p dist/pdf

#update version
update_ver(){
    local file="$1"
    echo "Updating version and date"
    sed -i.bak -E -e "s/^[[:space:]]*header-right:.*$/header-right: TKFS ${LABEL}/" \
        -e "s/^[[:space:]]*date:.*$/date: ${DATE_STRING}/" "$file"
    rm -f "$file.bak"
}

#creating a temp markdown file in the md dir that we will actually use in the md to pdf conversion
tempConv(){
    local SRC_MD="$1"
    local DEST_PDF="$2"
    local TMP_MD
    TMP_MD="$(mktemp "${PWD}/md/.tk.XXXX.md")"
    cp "md/${SRC_MD}" "${TMP_MD}"

    update_ver "$TMP_MD"
    local INPUT_4_BUILD
    INPUT_4_BUILD="$(basename "$TMP_MD")"
    echo "Typesetting '${SRC_MD}' as '${DEST_PDF}'"
    md2pdf "${INPUT_4_BUILD}" "${DEST_PDF}"
    rm -f "${TMP_MD}"

}

#sync to s3
syncs3(){
    aws s3 sync "dist/pdf/" "s3://${S3_BUCKET}/${S3_PREFIX}"
}

#convert
tempConv "ug_tkfs.md" "TKFS Administrator Guide.pdf"


if [[ "${1:-}" == "-push" ]]; then
  syncs3
fi

echo "complete"
