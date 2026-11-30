# TrustedSearch's TKFS -search mount, live

TrustedSearch (the lizard repo; "search" below) mounts its index with gocryptfs `-search`, which gets its keys from
keep, or from Nexus when search runs on its Nexus backend. These scripts run search from your checkouts against
either key service, and `test` checks the whole path end to end:

- `search-on-nexus.sh` runs Nexus (crypt) and search on their own Docker network.
- `search-on-keep.sh` runs search on the gatehouse docker stack's network, against the stack's keep.

Each builds Linux binaries of gocryptfs (this checkout), search and trogdor, and runs search in a
`tkfs-mount:local_dev` container with FUSE. State, certs and binaries go to `state/`, which git ignores.

## Requirements

- Docker with `/dev/fuse` (Docker Desktop works).
- The `tkfs-mount:local_dev` image. When it is missing, `up` builds it with `../build.sh`, which needs the ECR login
  in gatehouse's `docker/README.md`, and an SSH agent or `GH_TOKEN` for the private modules.
- Go, jq and curl, and git access to the private TrustedKeep modules.
- A checkout of search on the branch under test, at `$GOPATH/src/github.com/TrustedKeep/lizard` or in `SEARCH_DIR`.
- For `search-on-nexus.sh up`:
  - OpenSSL 3 or later; macOS's LibreSSL won't do.
  - crypt on `feature/tkfs-v2-nexus`, at `$GOPATH/src/github.com/TrustedKeep/crypt` or in `CRYPT_DIR`.
- For `search-on-keep.sh`, the gatehouse stack running (see "Start" in [../README.md](../README.md)). Set
  `STACK_CERTS` when its certs aren't in `$GOPATH/.../gatehouse/docker/certs`, `STACK_NETWORK` when its network isn't
  `gw_gw`, and `STACK_ADMIN_URL` when the gateway's TKFS admin API isn't at
  `http://localhost:13271/api/v1/tkfsdatakey`.

## Nexus

```
./search-on-nexus.sh up       # builds everything, starts Nexus (tkfs-nexus) and search (tkfs-search-nexus)
./search-on-nexus.sh test
./search-on-nexus.sh admin GET /api/search/tkfs/tenant1/instance
./search-on-nexus.sh down     # deletes Nexus's data volume, and with it every KEK
```

`up` makes certs with crypt's `modules/search/e2e` kit, with search's cert CN `search-connector` in place of the
kit's `admin`. It runs Nexus with a boltdb store and `systemsubjects = ["search-connector"]`, creates that user and
the namespace `tenant1` (set `NAMESPACE`), and bootstraps search with `Backend: "nexus"`. Nexus's admin API is on
https://localhost:19001 (`NEXUS_ADMIN_PORT`), with the admin password in `/nexus-data/initialization.json` in
`tkfs-nexus`.

Nexus builds in a `golang` container from your module cache. The first build compiles cgo and takes a few minutes;
later ones take seconds. While it runs, crypt's gitignored `aui/dist/admin-ui/browser/` gets an empty page if it has
none, which is removed afterwards.

Rerun `up` after a code change. It keeps Nexus's data, so KEKs survive, and gives search a fresh container. Nexus's
evaluation licence runs 30 days from the first `up`; after that a restarted Nexus stops serving Search, so run
`down` and `up`.

## keep

```
./search-on-keep.sh up        # builds gocryptfs, search and trogdor, starts search (tkfs-search-keep)
./search-on-keep.sh test
./search-on-keep.sh admin GET /instances      # the gateway's TKFS admin API
./search-on-keep.sh down      # removes search; keep holds its KEKs until the stack goes down
```

search bootstraps with the stack's tenant signer, `local_dev_signer`, so keep approves its CSR without an admin and
issues its cert and tenant token. Of the gateway's TKFS setup, only the blocklist applies to the search route; its
CAs, ACL and binding don't.

## What test checks

- search's ramdisk selects the key service: `gw.provider` and `gw.namespace` for Nexus, a tenant token for keep.
- The key service recorded search's index mount; for Nexus, under the namespace and not under `default`.
- A second mount serves; a remount reads its file back, so unwrap went through the key service; the key service
  recorded the unmount and the remount.
- A rekey requested through the admin API rotates before the next mount serves, and the old files still read.
- A block makes the next mount exit 33, and an unblock lets it mount again.
- search restarts and remounts its index, and reads it back.

The second mount runs a copy of gocryptfs named `tkfs-manual`, because search's shutdown signals every process named
`gocryptfs`, and stays mounted at `/m/manual/mnt`. Its NodeID is unique to the container, so the records the key
service keeps from earlier runs don't get in the way, and `test` can be run again. Use `shell` to look around and
`logs` for search's log.

To remove everything:

```
./search-on-nexus.sh down; ./search-on-keep.sh down; docker volume rm tkfs-search-gobuild; rm -rf state
```
