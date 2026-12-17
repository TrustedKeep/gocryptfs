# OS packages

`make_os_packages.sh` builds the `trustedkeep-tkfsv2` rpm and deb with [nfpm](https://github.com/goreleaser/nfpm),
from the files in `nfpm.yaml`, as keep, gatehouse and lizard build theirs.

## Building

The packages are made from the TKFS image for the checked out ref, so build it first, for the same architecture:

```bash
make amd_image amd_os_packages    # or arm_image arm_os_packages
make all_os_packages              # both architectures
```

`DEBUG_BUILD=false make ...` builds an optimized, stripped release. The image targets run `docker/build_images.sh`
and the package targets run `build/make_os_packages.sh`.

The script first pulls the ref's image from ECR, which replaces a local build of the same tag when ECR has one; it
falls back to the local image. The packages land in `output/`, where each run replaces only its own
architecture's:

```
output/
├── sbom/TKFS-2.0.0-amd64-cyclonedx.json
├── trustedkeep-tkfsv2-2.0.0-0~rc.20261210T002224Z.3f9f38b56f2a.x86_64.rpm
└── trustedkeep-tkfsv2_2.0.0-0~rc.20261210T002224Z.3f9f38b56f2a_amd64.deb
```

The package version is the TKFS version in `version.json`. A build from a tag is a release, numbered `-0`. Any
other build is a release candidate, `-0~rc.<build time>.<commit>`, which sorts before the release.

A release tag is the gocryptfs version the release is based on, then `-tk` and the TKFS version, e.g.
`v2.6.1-tk2.0.0`. `docker/build_images.sh` refuses to build from a tag whose `-tk` version doesn't match
`version.json`.

`DEBUG_BUILD=false PUSH=true make ...` (the script's `-push`) uploads the packages to
`s3://trustedkeep-distribution/tkfsv2/v<version>/bin/` and the SBOM to `.../sbom/`, or under `rc/tkfsv2/` for a
release candidate. `make all_os_packages` packages both architectures before it uploads either, with the script's
`-upload-only`, which uploads what an earlier run packaged from the same image. An upload refuses a debug build.

## What it installs

| Path | |
| --- | --- |
| `/usr/local/tkfsv2/bin/tkfsv2` | The TKFS binary |
| `/usr/lib/systemd/system/tkfsv2.service` | The mount |
| `/usr/local/tkfsv2/conf/tkfsv2.conf` | The mount's settings, kept on upgrade |
| `/usr/local/tkfsv2/certs/` | The host's gateway certificates |
| `/usr/local/tkfsv2/sbom/` | The SBOM |
| `/usr/local/tkfsv2/doc/LICENSES` | gocryptfs's license|

The layout follows keep's `/usr/local/trustedkms`.

The rpm depends on `fuse`, the deb on `fuse3`.

## Running the mount

Put three files in `/usr/local/tkfsv2/certs`:

- `client.cert.pem` and `client.key.pem`, the host's client certificate and key, from a CA uploaded under
  **Trusted CAs** on the gateway's TKFS page, with the certificate's DN allowed under **Access Control**;
- `gateway-ca.cert.pem`, the CA that signed the gateway's own certificate: **Show gateway CA** on the
  TrustedGateway admin UI's **Dashboard**, then **Download gateway-ca.cert.pem**.

Then:

```bash
mkdir -p /usr/local/tkfsv2/data /mnt/tkfsv2
chmod 700 /usr/local/tkfsv2/data    # keeps other users out of the cipherdir
chattr +i /mnt/tkfsv2    # the bare mountpoint refuses writes, so nothing lands there unencrypted while the mount is down
/usr/local/tkfsv2/bin/tkfsv2 -init -gateway-host <gateway>:7083 /usr/local/tkfsv2/data
systemctl enable --now tkfsv2
```

The paths, the certificate directory and the options are in `/usr/local/tkfsv2/conf/tkfsv2.conf`.

The unit waits up to 5 minutes for the mount to be ready, restarts it after a failure, and leaves it stopped after a refusal at start
(exit codes 33, 35 and 38). An upgrade does not restart a running mount.

A second mount needs its own settings, with their own cipherdir, mountpoint and `-health-check-port` in `TKFS_OPTS`,
and its own copy of the unit, which upgrades leave alone:

```bash
cp /usr/local/tkfsv2/conf/tkfsv2.conf /usr/local/tkfsv2/conf/second.conf    # then edit it
mkdir -p <its CIPHERDIR> <its MOUNTPOINT>
chattr +i <its MOUNTPOINT>
/usr/local/tkfsv2/bin/tkfsv2 -init -gateway-host <gateway>:7083 <its CIPHERDIR>
sed 's|conf/tkfsv2.conf|conf/second.conf|' /usr/lib/systemd/system/tkfsv2.service \
  > /etc/systemd/system/tkfsv2-second.service
systemctl daemon-reload
systemctl enable --now tkfsv2-second
```

## Next to TKFS v1

v1 comes in boundary's `tbagent` rpm, as `/usr/local/trustedboundary/bin/tkfs` and `tkfs.service`, which mounts
`/cipher` on `/data` with its health check on port 8000. No v2 file or unit name overlaps it, the default
settings above use other paths, and v2's health check defaults to port 8002, so both run on one host.
