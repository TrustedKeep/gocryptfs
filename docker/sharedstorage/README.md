# `-sharedstorage` mounts, live

`sharedstorage.sh` mounts one cipherdir with `-sharedstorage` from two containers, `tkfs-shared-a` and
`tkfs-shared-b`, on the gatehouse docker stack's network, so both get their keys through the stack's gateway and keep.
The two stand for two hosts: **a** mounts as `tkfs_host1` with NodeID `shared-a`, **b** as `tkfs_host2` with NodeID
`shared-b`, and the cipherdir is on the `tkfs-sharedstorage` Docker volume, which both mount at `/shared`.

The containers share one kernel and an ext4 volume, so this tests the ring, learning and the key service, not NFS or
EFS semantics across real hosts.

## Requirements

- Docker with `/dev/fuse` (Docker Desktop works), Go, jq, openssl and curl.
- The gatehouse stack running (see "Start" in [../README.md](../README.md)). For the `SharedStorage` record check to
  pass, its gateway and keep images must be built from the Phase 3.5 branches; older images fail only that check.
- The kit's client certs: run `../certs.sh`, or set `TKFS_CERTS` to another checkout's `docker/certs`.
- The `tkfs-mount:local_dev` image. When it is missing, `up` builds it with `../build.sh`. Only its runtime is used:
  gocryptfs is built from this checkout and mounted in.

Set `STACK_NETWORK` when the stack's network isn't `gw_gw`, and `STACK_ADMIN_URL` when the gateway's TKFS admin API
isn't at `http://localhost:13271/api/v1/tkfsdatakey`.

## Use

```
./sharedstorage.sh up         # trusts tkfs_ca, allows both DNs, makes a fresh filesystem, mounts it in a and b
./sharedstorage.sh test
./sharedstorage.sh admin GET /instances
./sharedstorage.sh shell a    # the files are under /m/mnt
./sharedstorage.sh logs b
./sharedstorage.sh down       # removes both containers and the volume
```

`-d`, before or after the command, mounts with gocryptfs `-d` in `up` and `test`: debug output, plaintext file names
included, in each container's `/m/mount.log` (`logs a`).

`up` changes the stack's TKFS policy: it adds `tkfs_ca.crt` as a trusted CA when it is missing and allows
`CN=tkfs_host1,O=TK-DEV` and `CN=tkfs_host2,O=TK-DEV`. Each `up` makes a new filesystem, so a new KEK and new
instance records. `test` can be rerun on the same filesystem, and leaves both mounted.

## What test checks

- keep records **a** and **b** as two instances of one KEK, each with its own DN, and flags both as shared storage.
- Each reads what the other writes: new files, an append to the other's file, a file in the other's directory, and
  25 files each written by both at once.
- A mount without `-sharedstorage` next to them exits 32, a second mount using **a**'s NodeID exits 37, and they keep
  serving.
- A rekey of **a** through the admin API rotates at its remount, and **a** writes under the new key. **b**, untouched
  meanwhile, learns it from its 10-second poll within 30 seconds and writes under it too, and **a** reads what it
  wrote. Both are checked on the key index stamped on the block in the cipher file.
  Files from before the rekey still read on both.
- Blocking `shared-b` makes **b**'s mount exit 33 while **a** still mounts; unblocking lets **b** mount and read
  everything back.
- keep records both unmounts, and `-fsck` finds no errors with both unmounted.

`test` runs with binding off. To check the refusal, recreate the gateway with `TKFS_REQUIRE_BINDING=true` (TESTING.md
step 10) and run `up`. It stops at **a**'s mount, which exits 35, and the log it prints ends with "the gateway refused
this instance: it requires instance binding, which a -sharedstorage mount cannot keep".
