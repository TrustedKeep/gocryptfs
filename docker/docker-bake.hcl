variable REGION {
  default = "us-east-1"
}
variable AWS_ACCOUNT_ID {
  default = "824638282610"
}
variable REPO {
  default = "${AWS_ACCOUNT_ID}.dkr.ecr.${REGION}.amazonaws.com/"
}
variable PRODUCT {
  default = "trustedkeep/tkfs"
}
variable TK_VERSION {}      // The TKFS version in "version.json"
variable TK_RELEASE {}      // Commits since the nearest tag; nonzero marks OS packages as release candidates
variable GO_VERSION {}      // go.mod's "go" directive
variable GIT_VERSION {}     // The git sha of HEAD
variable BINARY_VERSION {}  // What -version prints: "v" + TK_VERSION, plus "-rc.<sha>" off a tag
variable GIT_DIRTY {}       // "true" if the working tree had uncommitted or untracked changes
variable PRODUCT_VERSION {} // On a tag, "v" + TK_VERSION; otherwise the current git ref
variable TARGETARCH {}      // amd64 or arm64
variable PLATFORM {
  default = equal(TARGETARCH, "") ? "" : "linux/${TARGETARCH}"
}
variable ARCH_SUFFIX {
  default = equal(TARGETARCH, "") ? "" : "-${TARGETARCH}"
}
# If true (default), keep debug symbols and disable inlining/optimizations for delve.
# If false, an optimized, stripped release build.
variable DEBUG_BUILD {
  default = true
}

group "default" {
  targets = ["base"]
}

target "base" {
  context    = "."
  dockerfile = "docker/Dockerfile"
  target     = "base"
  labels = {
    "com.trustedkeep.version"              = "${TK_VERSION}"
    "com.trustedkeep.release"              = "${TK_RELEASE}"
    "com.trustedkeep.debug"                = "${DEBUG_BUILD}"
    "com.trustedkeep.dirty"                = "${GIT_DIRTY}"
    "com.trustedkeep.go.version"           = "${GO_VERSION}"
    "org.opencontainers.image.created"     = "${timestamp()}"
    "org.opencontainers.image.licenses"    = "Commercial"
    "org.opencontainers.image.version"     = "${PRODUCT_VERSION}"
    "org.opencontainers.image.revision"    = "${GIT_VERSION}"
    "org.opencontainers.image.vendor"      = "TwoSix Technologies"
    "org.opencontainers.image.title"       = "${PRODUCT}"
    "org.opencontainers.image.description" = "TKFS"
  }
  args = {
    GO_VERSION     = "${GO_VERSION}"
    REPO           = "${REPO}"
    GIT_VERSION    = "${GIT_VERSION}"
    BINARY_VERSION = "${BINARY_VERSION}"
    TK_VERSION     = "${TK_VERSION}"
    LDFLAGS        = "${DEBUG_BUILD ? "" : "-s -w"}"
    GCFLAGS        = "${DEBUG_BUILD ? "-N -l" : ""}"
  }
  platforms = ["${PLATFORM}"]
  tags = [
    "${REPO}${PRODUCT}:${PRODUCT_VERSION}${ARCH_SUFFIX}"
  ]
}
