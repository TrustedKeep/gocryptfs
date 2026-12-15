# syntax=docker/dockerfile:1

ARG REPO=824638282610.dkr.ecr.us-east-1.amazonaws.com/
ARG GO_VERSION=1.27
FROM ${REPO}trustedkeep/builder:${GO_VERSION} AS builder

# GOTOOLCHAIN=local guards the pin: a downloaded toolchain rejects -tk outright.
ENV GOFIPS140=v1.26.0-tk
ENV GOTOOLCHAIN=local

# build_images.sh sets these; docker/build.sh leaves them empty.
ARG GIT_DESCRIBE
ARG GCFLAGS
ARG LDFLAGS

RUN --mount=type=ssh \
    --mount=type=secret,id=GH_TOKEN \
    --mount=type=bind,source=.,target=/src \
    --mount=type=cache,sharing=locked,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build <<'EOF'
set -eux
# Setup ssh auth to GOPRIVATE repos
setup_tk_ssh

cd /src
mkdir -p /out
# The context has no .git, so the version build.bash reads from git comes in as GIT_DESCRIBE.
ldflags="${LDFLAGS:-}"
if [ -n "${GIT_DESCRIBE:-}" ]; then
  fuse="$(go list -m -f '{{.Version}}' github.com/hanwen/go-fuse/v2)"
  ldflags="${ldflags} -X main.GitVersion=${GIT_DESCRIBE} -X main.GitVersionFuse=${fuse} -X main.BuildDate=$(date -u +%Y-%m-%d)"
fi
CGO_ENABLED=0 go build -trimpath -buildvcs=false -gcflags="all=${GCFLAGS:-}" -ldflags="${ldflags}" -o /out/tkfsv2 .
# The certificate that verifies what -mock-aws proves comes from the tkutils this build uses.
tkutils="$(go list -m -f '{{with .Replace}}{{.Dir}}{{else}}{{.Dir}}{{end}}' github.com/TrustedKeep/tkutils/v2)"
awk '/^const MockCertPEM = `/{p=1; sub(/^.*`/, "")} p && /^`/{exit} p' "${tkutils}"/awsidentity/*.go >/out/aws_mock_identity.crt
test -s /out/aws_mock_identity.crt
EOF

FROM builder AS sbom
ARG GIT_VERSION
ARG TK_VERSION
RUN --mount=type=ssh \
    --mount=type=secret,id=GH_TOKEN \
    --mount=type=bind,source=.,target=/src \
    --mount=type=cache,sharing=locked,target=/go/pkg/mod <<'EOF'
set -eux
setup_tk_ssh
GOFLAGS=-mod=readonly generate_sbom \
    --product TKFS \
    --version "${TK_VERSION}" \
    --product-binary tkfsv2 \
    --source /src \
    --revision "${GIT_VERSION}" \
    --out /sbom \
    /out/tkfsv2
EOF

# The product: what the OS packages carry, laid out as they install it.
FROM ${REPO}trustedkeep/runner:latest AS base
RUN apt-get update && apt-get install -y --no-install-recommends fuse3 && rm -rf /var/lib/apt/lists/*
ENV TKFS_HOME=/usr/local/tkfsv2
ENV PATH=${TKFS_HOME}/bin:${PATH}
COPY --from=sbom /sbom/ ${TKFS_HOME}/sbom/
COPY --from=builder /out/tkfsv2 ${TKFS_HOME}/bin/tkfsv2

# The mount kit's image (build.sh, mount.sh); last, so a build without a target gets it.
FROM base AS mount
COPY --from=builder /out/aws_mock_identity.crt /usr/local/share/tkfs/aws_mock_identity.crt
COPY docker/entry.sh /usr/local/bin/tkfs-mount
ENTRYPOINT ["tkfs-mount"]
