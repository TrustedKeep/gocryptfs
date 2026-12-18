# TKFS v2 Review Guide

As of 2026-11-23. Living version: [TKFS v2 Review Guide](https://claude.ai/code/artifact/b55011d0-b567-41f6-bfcc-31332661db70).

TKFS v2 swaps TrustedBoundary for TrustedGateway and replaces per-file envelope keys with one KEK-wrapped data key per filesystem. On that base it adds key rotation, remote rekey, heartbeat revocation, optional EC2 instance binding and a gatehouse admin UI.

The work spans four repos: **gocryptfs** (the TKFS client), **gatehouse** (TrustedGateway), **keep** (TrustedKMS, which holds the KEKs and all TKFS state) and **tkutils** (shared model types).

| | TKFS v1 | TKFS v2 |
|---|---|---|
| Key service | TrustedBoundary | gatehouse data-key listener (mTLS, port 7083), backed by one KEK per instance in keep |
| Key model | A per-file key, wrapped under a TrustedBoundary envelope key and stored in the file's xattrs | One 32-byte data key per ring entry; HKDF derives the name key and the content key |
| Key at rest | `CEK` file and envelope xattrs | `KR` key ring holding only KEK ciphertext |
| On-disk format | v2 | v3 (hard break, migrate with `cp -a` through the plaintext view) |
| Concurrent mounts | Supported (`-sharedstorage`) | Supported (`-sharedstorage`), on one host or across hosts over NFS or EFS |

New in v2:

- **Rotation**: every write uses the newest key, including a write to an existing file; old data stays readable. Existing directories keep their name key, and an inode with xattrs keeps its xattr-name key.
- **Remote rekey**: an admin asks the gateway; the instance picks it up on its next heartbeat.
- **Revocation**: an ACL removal or a block takes effect at the next heartbeat and suspends the filesystem: it stays mounted, file operations fail with EACCES, and it resumes once the key service answers again.
- **Instance binding**: a gateway can require each instance to prove which EC2 machine it runs on.
- **Admin UI**: a TKFS page in gatehouse for instances, access control, trusted CAs and binding.

## Architecture

In v1 the client fetched envelope keys from TrustedBoundary by an ID stored in each file's xattrs, and unwrapped each file's key locally. In v2 the client talks only to a dedicated gatehouse listener, and keep makes the ACL and blocklist decisions.

```mermaid
flowchart LR
  subgraph host["EC2 host"]
    imds["IMDS<br/>rsa2048 identity doc"]
    tkfs["gocryptfs mount<br/>(TKFS client)"]
    kr[("KR key ring<br/>KEK ciphertext only")]
  end
  subgraph gw["gatehouse (ASG behind ELB)"]
    dk["data-key listener :7083<br/>mTLS, trusts TKFSTrustedCAs"]
    adm["admin API + TKFS UI<br/>RequireAdmin"]
  end
  subgraph kp["keep"]
    auth["TKFSPermissionCheck<br/>ACL + blocklist"]
    kek[("one KEK per instance<br/>id = KekID")]
    state[("policy, trusted CAs,<br/>registry, rekeys, bindings")]
  end
  op(["operator"])

  imds -. "identity proof" .-> tkfs
  tkfs <--> kr
  tkfs -- "generate / unwrap / heartbeat" --> dk
  dk -- "binding check if required,<br/>then KekWrap / KekUnwrap / upsert" --> auth
  auth --> kek
  auth --> state
  op --> adm -- "proxy" --> state
```

Besides the mTLS check against the trusted CA set, gatehouse decides instance binding, including refusing `-sharedstorage`, when `TKFSRequireBinding` is on. It also keeps TKFS KEK calls off S2S: it never relays one to a peer and refuses one a peer relays. A `-search` mount (not drawn) calls keep directly on :7070 with a tenant token, or Nexus when the ramdisk's `gw.provider` is `nexus`, skipping the gateway and the ACL; only the blocklist applies there.

## Phases

Seven phases are merged, each as squash-merged PRs into the `feature/tkfs-v2` branch of every repo it touched (epic TK-1082). Phase 4 has two PRs per repo: the binding work and the InstanceID to KekID rename. Nothing has merged past `feature/tkfs-v2`: the four release PRs opened on 2026-10-08 are still open (see [Sources](#sources)).

| Phase | Ticket | What landed | PRs: gocryptfs / tkutils / keep / gatehouse | Merged |
|---|---|---|---|---|
| 0 Contract and scaffolding | TK-1390 | Connector interface, in-process mock gateway, key-ring schema | #8 / - / - / - | 2026-07-20 |
| 1 Remove Boundary, gateway mTLS | TK-1391 | Boundary code deleted; mTLS client; dedicated gatehouse data-key listener; keep policy store and admin API | #9 / #76 / #239 / #354 | 2026-07-26 |
| 1.5 Transit wrap, key hygiene | TK-1416 | Wire types and client side of a per-call RSA-3072 transit wrap (servers wrap from Phase 2) | #10 / #78 / - / - | 2026-07-27 |
| 2 KEK lifecycle | TK-1392 | Envelope model removed; one HKDF-derived key; `KR` ring; format v3; `-search` moved to KEK | #12 / #79 / #249 / #356 | 2026-08-05 |
| 3 Rotation and rekeying | TK-1393 | Multi-key ring, per-object key index, op-counter rotation, heartbeat, pulled rekey, blocklist, one KEK per instance | #16 / #82 / #310 / #403 | 2026-09-29 |
| 4 Instance binding | TK-1394 (rename: TK-1082) | EC2 identity proof, gateway-enforced binding, identity-cert routes; then the InstanceID to KekID rename | #17, #18 / #85, #86 / #311, #312 / #404, #405 | 2026-10-02 |
| 5 Admin UI | TK-1434 | gatehouse TKFS page; Forget deletes the binding; docker test kit | #19, #20 / #87 / #313 / #406 | 2026-10-05 |
| 3.5 Shared storage | TK-1720 | Multi-mount `-sharedstorage` through an append-only ring; a NodeID per mount; instance records flag shared mounts, and the TKFS page groups instances by KEK | #28 / #96 / #387 / #435 | TBD |
| 6 Chores | TK-1740 | Planned: post-quantum (ML-KEM) transit wrap, "block pending" instance status, stale gocryptfs test and doc pruning, review findings | - | - |
| 7 Integration testing | TK-1741 | Planned: automated fake-gateway and real-stack suites (blocks, rekey, binding, shared storage, `-search`, backwards compatibility), xfstests | - | - |
| 8 Migration, docs, hardening | TK-1395 | Planned | - | - |

After Phase 5, fixes landed directly on `feature/tkfs-v2` with no phase PR, and the release PRs carry them. The largest are Thomas Herdman's 2026-11-03 outage and rotation hardening (gocryptfs `c119f98` and its tkutils, keep and gatehouse counterparts) and the 2026-11-09 to 11-16 review fixes in keep, gatehouse and tkutils.

## Key model

A filesystem's keys live in `KR`, a ring of entries that each hold one 32-byte data key as KEK ciphertext. keep holds the KEK; the plaintext key is never stored and, outside a generate or unwrap, exists only in mount memory. `gocryptfs.conf` carries no key material at all.

- **One key, two halves.** `cryptocore.New` HKDF-derives an EME name key and an AEAD content key from each entry, as stock gocryptfs does. The v1 envelope code (`tk_aead_*`, `CEK`, envelope xattrs) is gone.
- **The first mount generates, not `-init`.** `-init` writes the config and NodeID and never calls the key service. The first mount mints the key, writes the root `gocryptfs.diriv`, then persists the ring before anything uses the key.
- **No plaintext key between client and key service.** Each generate and unwrap mints an ephemeral ML-KEM-1024 transport key, and the gateway (keep or Nexus, on `-search`) returns the data key wrapped to it as `TransitWrappedKey`. See [Transit wrap](#transit-wrap).
- **Identity comes from the key.** keep mints one KEK on an instance's first generate, and its id is the instance's `KekID`. Every ring entry repeats it as `KeyID`, so `KeyID` never distinguishes entries; `Ciphertext` does.
- **Hygiene.** Memory is locked, and each plaintext key is zeroized right after `cryptocore.New`.

```mermaid
sequenceDiagram
  autonumber
  participant T as gocryptfs
  participant G as gatehouse :7083
  participant K as keep
  Note over T: -init writes gocryptfs.conf (with NodeID) only
  alt first mount (KR is empty)
    T->>G: generate {NodeID, transport pubkey, identity proof}
    G->>G: binding check, if required
    G->>K: KekWrap (DN from the client cert)
    K->>K: ACL + blocklist, mint KEK (id = KekID), new data key
    K-->>G: data key, KEK ciphertext, KekID, CreatedAt
    G->>G: pair the new instance with the proven machine, if required
    G-->>T: {KeyID, Ciphertext, TransitWrappedKey, CreatedAt}
    T->>T: write root diriv, then persist KR entry (ciphertext only)
  else later mounts
    loop every KR entry: the first alone, which binds an unbound instance, then 4 at a time
      T->>G: unwrap {KeyID, Ciphertext, transport pubkey, proof}
      G->>G: binding check, if required
      G->>K: KekUnwrap
      K-->>G: data key
      G->>G: pair an unpaired instance, if required
      G-->>T: TransitWrappedKey
    end
  end
  T->>T: cryptocore.New per entry, zeroize each key
  T->>G: first heartbeat, before the FUSE mount
  T->>T: mount and serve
```

Every retained entry must unwrap, or the mount fails before serving anything: a refusal or rejected credentials exits 33 without a retry, a 409 35, and anything else, after three tries, 36, which a restart retries.

## Data-key service and authorization

A call succeeds when three things hold: its client CA is trusted, its DN is in the ACL, and nothing in the blocklist names it. Binding adds a fourth on gateways that require it. On the `-search` route only the blocklist applies.

- **Listener.** gatehouse serves `generate`, `unwrap` and `heartbeat` on a dedicated mTLS port, 7083 by default (`TKFSDataKeyPort`). Its client-CA pool is the operator's trusted CA set, not the tenant PKI; keep refuses an upload holding any non-CA certificate. A supervisor starts the listener within seconds of the first CA reaching the gateway, reloads it when a CA is added, and rebuilds it, dropping open connections, when one is removed. It never loads an empty bundle, which would fail open: an empty set stops the listener once a keep read at least 30 seconds later confirms it.
- **keep decides.** gatehouse forwards to keep, where `tcv.TKFSPermissionCheck` checks the ACL and blocklist on every call. TKFS calls use `ServiceTKFS`, which skips keep's MCSE collection check and resolves KEKs only in TKFS's own namespace.
- **`-search` route.** TrustedSearch mounts call keep directly at `/keepsvc/tenantdatakey/*` on :7070 with a tenant token. keep skips the ACL there and applies only the blocklist. Its KEKs live apart from the gateway route's, so neither route can reach the other's. The route is passed in by the handler, never read from the wire. With `nexus` in the ramdisk's `gw.provider`, they call Nexus at `/tkfsdatakey/*` with a `Namespace` header instead; see [nexus-tkfs-v2-api.md](nexus-tkfs-v2-api.md). The mount re-reads TrustedSearch's ramdisk before each call, so it follows TrustedSearch's cert and token renewals; a file set it cannot use, such as one caught mid-write, keeps the previous credentials, and a change of key service or namespace waits for a remount.
- **Hard and soft blocks.** The DN comes from the verified certificate, so a DN block is hard. A KekID block is hard for key access, because unwrap only works under the KEK that id names; it is soft only on heartbeats. NodeID is self-asserted, so a NodeID block only stops a cooperative instance.

```mermaid
flowchart TD
  A["call arrives on :7083"] --> B{"client cert signed<br/>by a trusted CA?"}
  B -- no --> X1["TLS handshake fails: exit 33 at mount,<br/>an outage strike once mounted"]
  B -- yes --> C{"gateway requires<br/>binding?"}
  C -- no --> G
  C -- yes --> S{"-sharedstorage<br/>mount?"}
  S -- yes --> X2["409: exit 35 at mount,<br/>suspended once mounted"]
  S -- no --> E{"identity proof matches<br/>the instance's pairing?"}
  E -- no --> X3["403: exit 33 at mount,<br/>suspended once mounted"]
  E -- yes --> G{"keep: DN in ACL and<br/>not blocklisted?"}
  G -- no --> X3
  G -- yes --> OK["200 after KekWrap, KekUnwrap or upsert.<br/>With binding required, a mint or an unwrap<br/>of an unpaired instance pairs here."]
```

The gateway answers 502 when it cannot make the binding check (no usable identity cert, a failed pairing read, or a pairing that names no machine), cannot save a new pairing, or keep fails a heartbeat other than by refusing it. The client counts a 502 as an outage, not a refusal.

keep stores TKFS state per tenant under `tkfs`, in seven objects:

| keep path | Type | Holds | Read by |
|---|---|---|---|
| `tkfs/ca` | `TKFSTrustedCAs` | Client CA set | Every gateway, for the listener's trust pool |
| `tkfs/p` | `TKFSPolicy` | ACL (a set of DNs), blocklist, identity certs | keep on every call; gateways fetch only the identity certs |
| `tkfs/i/<kekID>/<id>` | `TKFSInstance` | Registry record of one DN, NodeID and machine: key index, last mount and unmount reports, host and whether it verified, route | Written when the instance first appears, mounts, unmounts, changes key or changes whether its machine verifies; another machine is another instance; read by a rekey request for `PastIdx`; shown in the admin UI |
| `tkfs/r/<kekID>/<id>` | `TKFSRekeyDirective` | Pending rekey for one instance: `PastIdx`, `RequestedAt` | Each heartbeat of that instance |
| `tkfs/b/<kekID>` | `TKFSBinding` | The machine an instance is paired with | Gateways requiring binding |
| `tkfs/k/<kekID>` | `TenantKek` | The instance's KEK, kept apart from MCSE's `kek/key` so neither service can name the other's | Every generate and unwrap; each heartbeat checks it exists |
| `tkfs/s/<kekID>` | `TenantKek` | A `-search` instance's KEK, kept apart from the gateway route's | The `-search` route's generate, unwrap and heartbeat |

The CA set is kept apart from the policy so that a policy which fails to decode cannot tear down the listener. It still fails every heartbeat in the tenant as an outage (keep 500, gateway 502), because keep reads the policy on each one, so every mount is suspended after three beats, and a new mount fails at unwrap, which reads it too. No admin route can rewrite an undecodable policy.

## Transit wrap

The data key never appears in a request or response body between gocryptfs and its key service: each generate and unwrap returns it encrypted to a throwaway ML-KEM-1024 key the client made for that one call. This protects against passive exposure of the decrypted traffic, including traffic recorded now and attacked later with a quantum computer, not against an attacker who can rewrite it.

```mermaid
sequenceDiagram
  participant T as gocryptfs
  participant G as gatehouse :7083
  participant K as keep
  T->>T: NewTransportKey: fresh ML-KEM-1024 key for this call
  T->>G: unwrap {KeyID, Ciphertext, TransportAlg, TransportPubKey}
  G->>G: ValidateTransportKey, 400 if unusable
  G->>K: KekUnwrap over OEC
  K-->>G: plaintext data key
  G->>G: TransitWrap: encapsulate to TransportPubKey, HKDF, AES-GCM seal, zeroize plaintext
  G-->>T: {TransitWrappedKey}
  T->>T: TransitUnwrap with the private key, require 32 bytes
  Note over T,G: mTLS carries the call, but nothing binds TransportPubKey to the client cert
```

- **Code.** tkutils `model/transit.go`. The client calls `NewTransportKey` and `TransitUnwrap` through `newTransport` and `unwrapTransit` in gocryptfs `internal/tkc/gwconnect.go`; the servers call `ValidateTransportKey` and `TransitWrap`.
- **Validation.** `ValidateTransportKey` accepts only a 1568-byte ML-KEM-1024 encapsulation key that passes FIPS 203's modulus check; RSA is refused. gatehouse checks it on every generate and unwrap before calling keep, so a bad key gets 400 and leaves no KEK or pairing behind; on `-search`, keep and Nexus check it after the permission check and before any KEK call, on every generate and unwrap.
- **Who wraps.** On the gateway route gatehouse wraps, after keep returns the plaintext over OEC, so the keep-to-gatehouse hop is outside this layer. On the `-search` route keep, or Nexus, wraps itself.
- **What it stops.** Request or response logging, a TLS key log, or a dump of TLS buffers yields nothing usable.
- **What it does not stop.** Anyone who can modify the decrypted request can swap in their own `TransportPubKey`, read the key, re-wrap it to the client's key and forward the reply. On an mTLS channel that needs a broken TLS layer, and anyone holding an allowed certificate can already unwrap a copied `KR` directly, unless the instance is paired and every gateway in the tenant requires binding.
- **Post-quantum, KEM then DEM.** A KEM cannot encrypt a chosen key, only agree on a fresh secret, so the server encapsulates to `TransportPubKey`, derives an AES-256 key with HKDF-SHA384, and seals the data key with AES-256-GCM. `TransitWrappedKey` is the 1568-byte KEM ciphertext followed by the seal. ML-KEM, HKDF-SHA384 and AES-GCM are all inside Go's FIPS 140-3 module. The TLS underneath stays classical, so this is the only post-quantum layer.
- **Testing.** `-mock-kms` has no wire and never wraps. The httptest fake gateway in `internal/tkc/gwconnect_test.go` exercises this path, including a check that the plaintext never appears on the wire.

## Rotation, rekey and heartbeat

Rotation appends a new data key to `KR` under the same KEK. Every content write uses it, an append to or overwrite of an existing file included, and so do new directories, symlinks and xattr values. Each data block names the key that sealed it, so a file can hold blocks under several keys. Nothing is re-encrypted, and old data stays readable under the key that wrote it. A ring index is the entry's position in `KR`, so the ring is append-only.

Every encrypted object names its key index explicitly. There is no trial decryption, and a missing index is an error, never a default of 0.

| Object | Key half | Where the index lives |
|---|---|---|
| File content | content | Cleartext 2-byte prefix on each data block |
| Symlink target | content | Cleartext 2-byte prefix ahead of the ciphertext |
| Xattr value | content | Cleartext 2-byte prefix ahead of the ciphertext |
| Filename | name (EME) | The directory's `gocryptfs.diriv`, now 18 bytes |
| Xattr name | name (EME) | Per-inode marker xattr `user.gocryptfs_keyidx.<n>` |
| Long-name `.name` file | name (EME) | Inherits its directory's index |

Three things trigger a rotation:

1. **Op counter.** After 2^30 encrypt operations on the active key (about 4.4 TB at 4 KiB blocks). The count is persisted in `KR`, so it spans mounts. `-rotate-op-threshold` can lower it but not raise it; only `-ro` disables it.
2. **`-ctlsock`.** `{"Rotate": true}` returns the new `KeyIdx`, which the key service sees at the next scheduled heartbeat.
3. **Remote rekey.** An admin asks the gateway, and the instance pulls the request on its next heartbeat. Nothing dials the instance.

Each rotation, and each op-count flush, first checks that `KR` on disk is still the ring the mount holds keys for, and a rotation checks again after the key service answers. The ring lock is host-local on NFS, EFS and SMB, so a second host can change it; a mount without `-sharedstorage` then suspends until remounted, rather than rotate onto or count against an entry that is not its own, while a `-sharedstorage` mount learns the entry. Each entry is published with `link(2)`, so two writes at the same moment cannot drop one.

```mermaid
sequenceDiagram
  participant A as admin
  participant G as gatehouse
  participant K as keep
  participant T as gocryptfs
  A->>G: POST /api/v1/tkfsdatakey/instance/:kekID/:id/rekey
  G->>K: POST tkfsinstance/:kekID/:id/rekey
  K->>K: directive: PastIdx = recorded KeyIdx, RequestedAt = now
  K-->>G: directive
  G-->>A: 202 with the directive
  Note over T: within one 5-minute heartbeat
  T->>G: heartbeat {NodeID, KekID, KeyIdx, KeyCreatedAt}
  G->>K: record the beat if anything changed, read directive
  K-->>G: command: rekey
  G-->>T: command: rekey
  T->>G: generate under the same KekID
  G->>K: KekWrap under the instance's KEK
  K-->>G: data key, KEK ciphertext, CreatedAt
  G-->>T: TransitWrappedKey, Ciphertext, CreatedAt
  T->>T: append KR entry, every write now uses the new index
  T->>G: report heartbeat with the new KeyIdx, sent at once
  G->>K: upsert, directive now satisfied
  K-->>G: no command
  G-->>T: no command
```

A directive is satisfied once the instance reports an index other than `PastIdx` on a key keep created after `RequestedAt`. Every timestamp in that rule is keep's, so the TKFS host's clock decides nothing (`KeyCreatedAt` is keep's stamp, relayed by the instance).

The heartbeat runs every 5 minutes and is not configurable, because it sets the revocation window. The first one goes out before the FUSE mount, so a refusal fails the mount with no mountpoint attached: a 403 or 401 exits 33 and a 409 exits 35. Anything else is tried up to four times, 5 seconds apart, then exits 36 (33 if the TLS handshake refused the client certificate). The ring unwrap, or a first mount's generate, runs earlier still and exits the same way: 33 or 35 on a refusal, otherwise 36 (an unwrap after three tries).

| Heartbeat answer | Effect |
|---|---|
| 200 | Reset the failure count, and resume if nothing else holds the mount suspended; run a `rekey` if one came back |
| 403 | Suspend now: authorization is gone |
| 409 | Suspend now: a gateway requiring binding refused `-sharedstorage` |
| 404 or 501 | Count it like any outage: the first heartbeat already proved the route |
| 200 with keep's `redirect` body (a keep node still unsealing) | `-search`: try the next host, and count it like any outage if none answers. The gateway answers it 502 |
| Anything else: transport or TLS failure, 401, other 4xx or 5xx | Count it; the third in a row suspends |

A rekey or op-counter rotation that cannot get a new key is retried at the next interval, and the third failing interval in a row suspends. A refusal, a new key wrapped under a KEK other than the filesystem's, or a key ring that cannot take or persist the new entry, suspends at once. Before mounting, any of these ends the mount instead (33, 34 or 35). The monitor waits on each key-ring call at most 20 s (`onRing`, heartbeat.go), so the heartbeat goes out while the cipherdir's storage hangs: every interval in which a call is still running strikes like a failed rotation, `-ro` included, and a failure it returns late that suspends at once still does.

A running mount is never unmounted by the key service (`keygate.go`): an unmounted mountpoint is an ordinary directory, so a writer that does not notice would put plaintext on the local disk. Suspended, it stays mounted and keeps beating, but every operation fails with EACCES, stat and statfs of the mountpoint included, as do the control socket's EncryptPath and DecryptPath, and the health check answers 503; only release, flush and fsync of what is already open, and the kernel's writeback of pages a mapping has dirtied (refusing it would discard them), still work. It also has the kernel drop the cached pages of files still open (go-fuse ≥ 2.11 makes that notify safe against unmount), so a mapping made before faults instead of reading or changing them; until a file's drop finishes, its mapped pages can still be changed and written back. It resumes at the end of the first interval whose heartbeat is answered, unless a demanded rotation was refused in it or has failed three intervals in a row (stalled key-ring work included), with no remount, and reports a mount event as it does, which stamps the record's last-mounted time. An outage spanning three heartbeats (possible after 10 minutes, certain after 15) therefore suspends every filesystem in the tenant that uses the failed service, and they resume within an interval of it ending.

| Exit code | Meaning |
|---|---|
| 31 | The health-check port could not be bound |
| 32 | Another process on this host is already using the filesystem, and one of the two is a mount without `-sharedstorage` or a `-fsck` run |
| 33 | Before mounting: instance refused (403), or credentials rejected (401, or a TLS alert refusing the client certificate) |
| 34 | Before mounting: the op count could not be persisted, or an op-counter or rekey rotation failed other than by a refusal |
| 35 | Before mounting: a gateway requiring binding refused a `-sharedstorage` mount |
| 36 | Before mounting: the first heartbeat, a key-ring unwrap or a first mount's key generation failed other than by a refusal |
| 37 | Another writable mount of the filesystem, on this host or another sharing its storage, is using this mount's NodeID |
| 38 | The binary runs in FIPS mode, and `-init -xchacha` or the filesystem asked for XChaCha20-Poly1305 |

systemd units should set `RestartPreventExitStatus=33 35 38`, so a mount that failed to start on an outage (36) restarts and a refusal does not, and `SuccessExitStatus=15`, since a mount SIGTERM unmounted exits 15. The rpm's `tkfsv2.service` (`build/`) sets both.

Rotation is forward-only. A data block keeps its key until a write touches it, a directory keeps its name key, and an inode keeps the xattr-name key of its first xattr, so the root directory's names never rotate. Rotation also does not contain a KEK compromise, since one KEK wraps every entry; the answer to that is a new instance.

## Shared storage

Phase 3.5 (TK-1720) brings back `-sharedstorage`: several mounts of one cipherdir, on one host or across hosts over NFS or EFS. The work is in gocryptfs: keep already files a registry record per DN, NodeID and machine, and `-node-id` gives each concurrent mount its own NodeID. The server side only records a `SharedStorage` flag from the heartbeat, which the TKFS page shows; a gateway requiring binding refuses a shared mount.

The idea is to make key state write-once again, as it was in v1. `KR` becomes a directory, and each ring index is claimed with `link(2)`, which the backing filesystem arbitrates, so no lock guards key material.

| Path under `KR/` | Holds | Written by |
|---|---|---|
| `NNNNN` | One ring entry `{KeyID, Ciphertext, CreatedAt}` | Published once by `link(2)`, never rewritten |
| `ops/NNNNN.<mountID>` | One mount's op count under index NNNNN | Only that mount |
| `format` | Format-defining config fields | Published once by the first mount |
| `xattr.lock` | Byte-range lock target for xattr markers | Nobody; it is only locked |
| `nodes/…` | One lock file per NodeID, held by every writable mount; a second live writable mount with the same NodeID is refused (37) | Its first holder; never removed |
| `.tmp.<mountID>.<seq>` | Staging for every publish | Its mount; garbage-collected after an hour |

```mermaid
sequenceDiagram
  participant A as mount A (host 1)
  participant FS as KR/ on shared storage
  participant B as mount B (host 2)
  A->>A: op count reaches threshold, generate a key
  B->>B: rekey arrives, generate a key
  A->>FS: link(tmp, KR/00003)
  FS-->>A: created: A wins
  B->>FS: link(tmp, KR/00003)
  FS-->>B: EEXIST: B loses
  B->>FS: read KR/00003
  B->>B: discard own key, unwrap and adopt A's entry
  Note over A,B: both now write under index 3, and one rotation adds one entry
```

- **Learning.** Each mount re-reads `KR/` every 10 seconds and whenever it meets an index it does not hold, then unwraps and installs the new entries.
- **Op counts.** Each mount writes its own shard, and the head key's shards are summed against the threshold.
- **Guards.** Each guard stops harm upstream cannot suffer, because TKFS has a shared ring; anything else matches upstream. Without `-sharedstorage` a mount holds the cipherdir exclusively, so on one host it and any other mount refuse each other (exit 32). A writable shared mount must run on Linux and pass a `link(2)` probe in `KR/` (exit 1); as upstream, the filesystem type is not checked; a shared publish never falls back to a rename another host could race. `KR/format` refuses a writable mount whose config disagrees with the first one (exit 8). Across hosts, a mount without `-sharedstorage` suspends on an entry it did not write. A mount that cannot unwrap the head keeps writing under the previous key, but a rekey or op-count rotation it is due fails and strikes.
- **Not covered.** Concurrent writes to the same file (upstream v2.7.0 fixes them with byte-range locks, [#754](https://github.com/rfjakob/gocryptfs/issues/754), arriving with the next upstream merge; the unreleased [0363a138f](https://github.com/rfjakob/gocryptfs/commit/0363a138f8125604d75d9ca84be4092482b622df) stops a grow after truncate replacing the header and arrives once upstream releases it), and `-fsck`. Binding is also out of scope: a gateway requiring binding refuses `-sharedstorage` with exit 35.

## Instance binding

A gateway that requires binding pairs each instance with the first EC2 machine to mint or unwrap through it, then refuses calls from any other machine. A stolen client certificate plus a copied cipherdir therefore stops working elsewhere.

- **Proof.** EC2's IMDS `rsa2048` signature: PKCS#7, RSA-2048 over SHA-256, which verifies under `fips140=only`. The client fetches it once per mount and sends it on generate, unwrap and heartbeat.
- **Verification.** gatehouse verifies offline against identity certs an admin uploads, one per AWS region. None are built in, and a cert embedded in the proof is never trusted.
- **The switch.** gatehouse startup config `UserData.TKFSRequireBinding` (docker: `TKFS_REQUIRE_BINDING`), off by default. It is per gateway, so a mixed fleet enforces only where it is set: a gateway without it serves a paired instance to any machine. Roll it out in this order: upload the identity certs, set the flag on every gateway in the tenant, then restart each TKFS mount.
- **The machine.** Account ID, region and EC2 instance ID. Image ID and private IP are recorded but not matched; the admin UI shows neither. The registry tells instances apart by the machine the document names, verified or not, so a gateway gaining or losing its identity certs does not split a mount in two.
- **The pairing.** Stored in keep at `tkfs/b/<kekID>`, one per filesystem, written only after keep authorizes the call. It never moves. Forgetting any of the filesystem's instances removes it, and so does an admin unbind.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Unpaired: first mint, gateway without the flag
  [*] --> Paired: first mint, gateway requiring binding
  Unpaired --> Paired: unwrap at remount, gateway requiring binding
  Paired --> Paired: any call proving the same machine
  Paired --> Unpaired: Forget any instance, or unbind
```

Behind a gateway requiring binding, an unpaired instance's heartbeat or rotation is refused, so mounts already running when the flag goes on stay suspended until restarted by hand, and the restart's unwrap pairs them. A call proving another machine, or none, gets 403: exit 33 at mount, suspension once mounted. While the gateway has no usable identity cert, a call carrying a proof gets 502 instead, which the client counts as an outage.

What it does not close:

- **The proof can be replayed.** It is a static signed document with no nonce or expiry, so anyone who can read IMDS on the paired instance can replay it.
- **A modified client can mount elsewhere.** Replay on another machine also needs a valid client cert and key plus the filesystem's key ring. With those, a modified client can mount there.
- **Pairing is trust on first use.** An instance is bound to the first machine that mints or unwraps its key through a gateway that requires binding, and nothing checks that this is the intended machine. Forgetting any of its instances, or unbinding, removes the binding, and the next machine to unwrap becomes the bound one.

`-search` mounts send no proof and are never paired. They cannot reach any gateway instance's KEK, since the `-search` route has its own. `-mock-aws`, set at `-init`, proves one fixed fake machine (`i-00000000000000000` in `us-east-1`) for dev stacks, which verifies once the kit's `aws_mock_identity.crt` is uploaded.

## Admin UI

gatehouse's cobblestone UI gains a TKFS page with four tabs, in `cobblestone/src/app/tkfs/`. Every action calls a `RequireAdmin` route under `/api/v1/tkfsdatakey/`, which gatehouse proxies to keep.

| Tab | Shows | Actions |
|---|---|---|
| Instances | One row per instance (a KEK's DN, NodeID and machine), plus one per pairing whose KEK has no instance. Status: Active or Unmounted (the later of the instance's last mount and unmount reports; a record is created mounted), Blocked, Refused (the UI's prediction under binding; the tooltip says whether the filesystem is not bound, the machine is unverified or it is another machine) or No record. Blocked and Refused instances that are mounted stay mounted with their file operations failing. A Last Mounted column; a Host column when keep supports binding (the machine its identity document names, marked unverified until an identity cert verifies it, binding on or off), and a Binding column (Bound, Not bound, Search mount) when this node requires it | Rekey (rows with a record), Block, Forget (an instance), or unbind (a row with no instance) |
| Access Control | Allowed DNs and the blocklist | Add or remove a DN; add or remove a block on DN, NodeID or KekID |
| Trusted CAs | The listener's client CA set; a warning when it is empty | Upload a PEM CA cert or chain (any non-CA cert refuses the upload); remove by fingerprint |
| Instance Binding | Whether this gateway node requires binding (read-only) and the identity certs | Add or remove an identity cert |

The Instance Binding tab is hidden when keep is too old to support binding or the policy cannot be read. Forget deletes the instance record, any pending rekey, and the filesystem's pairing. A mount that is still running registers again on its next heartbeat, or is suspended behind a gateway requiring binding once its pairing is gone. keep audits every change made here, and each new pairing, as a KMS-config event; heartbeats are not audited.

## Security model and known limits

The KEK model makes a stolen cipherdir useless without the key service and gives revocation a bounded window. It does not protect a compromised machine that is authorized and running: the key is in its memory, and its certificate can replay generate and unwrap.

| Limit | Detail | What narrows it |
|---|---|---|
| `KR` is a bearer capability within a tenant | Unwrap selects the KEK by the `KeyID` in `KR` and checks only that the caller's DN is allowed and not blocked (on `-search`, only the blocklist), so any authorized client holding another filesystem's `KR` can unwrap it | The routes' separate KEKs: `-search` finds only KEKs under `tkfs/s/`, so a gateway `KR` never unwraps there, paired or not. Binding, for paired instances: a gateway requiring binding refuses other machines. Separate tenants |
| NodeID is self-asserted | A NodeID block is soft. DN and KekID blocks refuse key release, but no block stops a running mount that ignores the refusal | Block the DN or KekID, remove the DN from the ACL, or remove its CA |
| Outage suspends the fleet | An outage spanning three heartbeats (10 to 15 minutes) suspends every mount that uses the failed service: gateway mounts for a gateway outage, all of them for keep. So does a stored policy that fails to decode, and no admin route can repair one | Accepted trade for bounded revocation. The mounts stay up and resume within an interval of the outage ending |
| Removing the last trusted CA | The listener stops once keep confirms the empty set, at least 30 seconds after the gateway first sees it. Gateway mounts in the tenant are then suspended after three failed heartbeats, and resume once a CA is back | The UI warns and asks to confirm before removing the last CA |
| The mountpoint while nothing is mounted | Before the first mount, after a crash or a failure before mounting, and after a stop or an `-idle` unmount, the mountpoint is an ordinary directory, so a writer that does not notice puts plaintext on the local disk. The next mount refuses a non-empty mountpoint (exit 10), but only after the fact | `chattr +i` on the empty mountpoint, documented in MANPAGE.md |
| A suspended mount keeps its keys | Suspension refuses file operations and drops open files' cached pages, but does not wipe the data keys from memory | Unmount the instance on the host |
| Transit wrap is passive-only | The transport key is not bound to the mTLS identity, so an active middlebox that rewrites bodies is out of scope | TLS to the gateway |
| Rotation is forward-only | Blocks no write has touched since, existing directories' names and existing inodes' xattr names keep their keys; a KEK compromise is not contained by rotation | New instance and copy the data |
| Binding is trust on first use | Anything that can read IMDS on the paired machine can replay its static proof; Forget reopens pairing | IMDSv2 required (`HttpTokens=required`) with hop limit 1, which also keeps bridged containers off IMDS, so TKFS must run on the host or with host networking |
| FIPS mode is not FIPS 140-3 compliance | FIPS mode (`GOFIPS140`, or `GODEBUG=fips140=on`) limits content to AES-GCM and refuses `-xchacha` (38), but file and xattr names are encrypted with EME, which FIPS 140-3 does not approve and `fips140=only` cannot detect | None yet: replacing EME is a format change |
| `-mock-kms` | No heartbeat, so no revocation or rekey, and its KEKs sit in plaintext in a temp-dir file; tests on it cannot catch those regressions | The docker test stack. A mock filesystem mounts only when `-mock-kms` is given again |

Open decision: soft isolation below the certificate boundary was accepted on 2026-07-29 for now (the boundary was then the DN; since Phase 3 it is the tenant), to be reassessed when the epic closes. A hard per-filesystem boundary would need an authenticated per-filesystem identity, such as a certificate per filesystem.

## Review map

Start in gocryptfs `mount.go` and follow the key from `KR` to the cipher cores; the server side is thin handlers around keep's KEK operations. In gocryptfs, non-test Go code is +2,958 / -1,486 lines against `tkfs` (`fdb3bd4`), which the branch merged on 2026-10-07; tests add about 4,500.

| Repo | Where to look | What to check |
|---|---|---|
| gocryptfs | `mount.go`: `doMount`, `initFuseFrontend`, `generateInitialDataKey`, `buildKeySets`, `keyServiceExit` | Order on first mount (diriv, then ring, then heartbeat, then FUSE); every unwrap failure is fatal |
| gocryptfs | `heartbeat.go` (`keyServiceMonitor`), `rotate.go` (`keyRotator`), `keygate.go` (`keyGate`, `gatedFS`) | Three-strike and immediate-suspension rules for heartbeats and rotations, which operations a suspension refuses and which cached pages it drops, and which pre-mount failures exit 33, 34, 35 or 36 |
| gocryptfs | `internal/configfile/keyring.go`, `config_file.go`, `validate.go` | Append-only ring; every entry shares one KeyID; empty ring only before the first mount |
| gocryptfs | `internal/contentenc/`, `internal/nametransform/diriv.go`, `names.go`, `internal/fusefrontend/node_xattr.go`, `root_node.go` | Explicit key index on every object; no default of 0; 18-byte diriv; xattr marker |
| gocryptfs | `internal/contentenc/content.go` (`encryptBlock`), `internal/fusefrontend/file.go` (`doWrite`), `internal/ctlsocksrv/ctlsock_serve.go`, `internal/exitcodes/exitcodes.go` | Every write seals under the write key; over a block the mount cannot read, a full-block write re-seals it and a partial one is EIO, not a panic; ctlsock `Rotate`; exit codes 31 to 37 |
| gocryptfs | `internal/tkc/`: `gateway.go`, `gwconnect.go`, `search_connect.go`, `machine.go`, `mock_gwconnect.go` | Transit unwrap; mapping of 403, 409, 401, TLS certificate alerts and 404/501 to the errors that pick the exit code; identity proof fetch |
| tkutils | `model/`: `tkfsdatakey.go`, `transit.go`, `tkfspolicy.go`, `tkfsidentity.go`, `tkfscontrol.go`, `tkfsinstance.go`; `awsidentity/`; `tcutils/restartable_http.go` | Wire types; ML-KEM-1024 transit and `ValidateTransportKey`; blocklist matching; the rekey rule (`OutstandingFor`); PKCS#7 verify and its 8 KiB cap; listener cert-refresh retries |
| keep | `tcv/tkfs.go`, `tcv/object_keywrap.go`, `tenants/tenant_mgr_tkfs*.go` (`TKFSKekWrap`, `TKFSKekUnwrap`), `tenant_mgr_keywrap.go`, `tenant_mgr_paths.go` | The single `TKFSPermissionCheck`; one KEK per instance, resolved by id only under its route's path (`tkfs/k/` for the gateway, `tkfs/s/` for `-search`), never in MCSE's `kek/key` |
| keep | `web/tkfspolicy.go`, `tkfscas.go`, `tkfsinstance.go`, `tkfsbinding.go`, `tenantdatakey.go` | Admin routes and their audit records; heartbeat upsert and rekey directive; `-search` route applies only the blocklist |
| gatehouse | `management/tkfsdatakey.go`, `tkfsbinding.go`, `tkfsinstance.go`, `tkfsrekey.go`, `tkfsdatakey_admin.go`, `ctx/tkfscas.go`, `ctx/tkfsidentitycerts.go`, `oec/oec.go`, `oec/s2s_object_proxy.go` | Listener supervisor; binding check order; key zeroized on every error path; TKFS KEK calls never cross S2S |
| gatehouse | `cobblestone/src/app/tkfs/` | The four admin tabs |

To try it end to end, gocryptfs `docker/` holds a test kit that mounts TKFS against the gatehouse docker stack, with binding switched by `TKFS_REQUIRE_BINDING`.

## Running the stack

The gatehouse docker stack runs the gateway, keep and the admin UI; gocryptfs `docker/` runs TKFS mounts in containers on its network. The full reference is [docker/README.md](../docker/README.md).

You need Docker with buildx, FUSE on the host (`/dev/fuse`), OpenSSL 3 or later (macOS's LibreSSL lacks `req -CA`), jq, the aws CLI for the ECR login described in gatehouse `docker/README.md`, and an SSH agent with keys loaded or `GH_TOKEN` for the private TrustedKeep modules. `certs.sh` and every `mount.sh` rebuild the mount image, so they need the agent or token too. Check out gatehouse, keep and gocryptfs on `feature/tkfs-v2`.

1. Build the server images from the `feature/tkfs-v2` checkouts. Each is tagged `:local_dev`, which a build from any other branch overwrites:

    ```
    gatehouse/docker/build_images.sh
    keep/docker/build_images.sh
    ```

2. Start the stack, in gatehouse `docker/`. This `up` recreates keep and loses every KEK, so use it only for a fresh start. It needs host ports 7070-7083 free, so first stop any other local stack, such as keep's own.

    ```
    ./certs.sh        # once a year
    docker compose up -V --force-recreate --remove-orphans -d --wait
    ```

3. Make the TKFS certs, in gocryptfs `docker/`. `certs.sh` reads the stack CA from `$GOPATH/src/github.com/TrustedKeep/gatehouse/docker/certs`; when the stack runs from another checkout or a worktree, point `STACK_CERTS` at that checkout's `docker/certs`.

    ```
    STACK_CERTS=<gatehouse checkout>/docker/certs ./certs.sh
    ```

4. Trust the TKFS CA and allow the DNs. In the UI at https://localhost:7071 (certificate `local_dev_admin1`), open **TKFS**, add `docker/certs/tkfs_ca.crt` under **Trusted CAs**, and allow `CN=tkfs_host1,O=TK-DEV` and `CN=tkfs_host2,O=TK-DEV` under **Access Control**. Or use the stunnel port, which presents admin1 for you:

    ```
    curl -XPOST --data-binary @certs/tkfs_ca.crt http://localhost:13271/api/v1/tkfsdatakey/ca
    curl -XPUT 'http://localhost:13271/api/v1/tkfsdatakey/acl?dn=CN=tkfs_host1,O=TK-DEV'
    curl -XPUT 'http://localhost:13271/api/v1/tkfsdatakey/acl?dn=CN=tkfs_host2,O=TK-DEV'
    ```

    The data-key listener starts within about 15 seconds of the first CA being added.

5. Mount, each in its own terminal. Ctrl-C unmounts.

    ```
    ./mount.sh a                  # as tkfs_host1
    ./mount.sh b tkfs_host2       # a second instance
    docker exec -it tkfs-a sh     # files are under /tkfs/state/a/mnt
    ```

6. Optional binding. Add `docker/certs/aws_mock_identity.crt` under **Instance Binding**, then recreate the gateway with binding on, in gatehouse `docker/`:

    ```
    TKFS_REQUIRE_BINDING=true docker compose up -d --force-recreate --no-deps --wait gateway
    ```

    Mounts already running are suspended on their next heartbeat; remount each to pair it.

After a code change:

- **gocryptfs:** remount; `mount.sh` rebuilds the image.
- **gatehouse or UI:** run `./build_images.sh`, then `docker compose up -d --force-recreate --no-deps --wait gateway`. keep and its KEKs survive. Pass `TKFS_REQUIRE_BINDING=true` again if binding was on.
- **keep:** run its `build_images.sh`, then tear down and redo steps 2 to 6; recreating `kms` loses every KEK.

To pause, run `docker compose stop` and later `docker compose up -d --wait` in gatehouse `docker/`; prefix the `up` with `TKFS_REQUIRE_BINDING=true` if binding was on, or the gateway comes back with it off. To tear everything down, stop every mount (`docker ps -q --filter name=tkfs- | xargs -r docker stop`), then run `docker compose down -v` in gocryptfs `docker/` and again in gatehouse `docker/`. That deletes every KEK, so the old filesystems can never be mounted again.

[docker/TESTING.md](../docker/TESTING.md) lists the ten manual checks from TK-1434 and TK-1394: no CA, CA added, DN not allowed, DN allowed, untrusted CA, rekey, block, revoke, unreachable, and binding.

### `-search` mounts

TrustedSearch mounts its index with `-search`, getting its keys from keep, or from Nexus when it runs on its Nexus backend. [docker/search/](../docker/search/README.md) runs TrustedSearch from your checkouts against either, and its `test` checks remount, rekey, block and restart end to end:

```
docker/search/search-on-keep.sh up && docker/search/search-on-keep.sh test      # on the stack above
docker/search/search-on-nexus.sh up && docker/search/search-on-nexus.sh test    # needs a crypt checkout
```

### `-sharedstorage` mounts

[docker/sharedstorage/](../docker/sharedstorage/README.md) mounts one cipherdir from two containers with different certs and NodeIDs on the stack above, and its `test` checks cross-mount reads and writes, the instance records, a rekey one mount learns from the other, a block, and fsck:

```
docker/sharedstorage/sharedstorage.sh up && docker/sharedstorage/sharedstorage.sh test
```

## Automated tests

All four repos test with plain `go test`. gocryptfs needs FUSE and a fresh binary, and keep and gatehouse need their UI assets generated first.

| Repo | Setup | Run | Notes |
|---|---|---|---|
| gocryptfs | `go build -o gocryptfs .` | `go test ./...`, or `./test.bash` for build, vet and tests together | Tests under `tests/` run `../../gocryptfs`, so a stale binary gives false results. TKFS integration tests are in `tests/tkfs_kek/` (20, on `-mock-kms`); heartbeat and rotation unit tests are in the root package. FIPS check: `GOFIPS140=v1.26.0 ./test.bash`, which builds the binary and the tests in FIPS mode; the docker image builds with `v1.26.0-tk` |
| tkutils | none | `go test ./model/... ./awsidentity/... ./tcutils/... ./stringutil/...` | FIPS check: `GOFIPS140=v1.0.0 GODEBUG=fips140=only go test ./awsidentity/` |
| keep | `go generate ./kms-ui-2/package.go` (needs `go-bindata`, Node 24.22.1+ and npm 11+; it bundles `$GOPATH/src/github.com/TrustedKeep/keep/kms-ui-2/dist`, so run it from that checkout); cgo on | `go test ./tcv/ ./tenants/ ./web/` | Only `web/` needs the UI assets |
| gatehouse | `go generate ./cobblestone/package.go` (needs `go-bindata`, Node 24.22.1+ and npm 11+) | `go test ./management/ ./ctx/ ./oec/ ./config/` | |
| gatehouse UI | Node 24.22.1+ and npm 11+ (`cobblestone/.nvmrc`; `engine-strict` refuses older); Chrome, or `CHROME_BIN` | in `cobblestone/`: `npm ci && npm run lint && npm run test:ci && npm run build:prod` | |

Known gocryptfs failures that are not TKFS: `tests/matrix` `TestUtimesNano`, and `TestForceOwner`, `TestDirectMount` and `tests/root_test` unless `/etc/fuse.conf` has `user_allow_other`.

## Sources

The phase design docs were removed from `feature/tkfs-v2` on 2026-10-06; these links go to `b80a94f`, the last commit that has them:

- [Phase 1.5: transit wrap and key hygiene](https://github.com/TrustedKeep/gocryptfs/blob/b80a94f/Documentation/phase-1.5-transit-wrap-and-key-hygiene.md)
- [Phase 2: KEK lifecycle](https://github.com/TrustedKeep/gocryptfs/blob/b80a94f/Documentation/phase-2-kek-lifecycle.md)
- [Phase 3: rotation and rekeying](https://github.com/TrustedKeep/gocryptfs/blob/b80a94f/Documentation/phase-3-rotation-rekeying.md)
- [Phase 4: instance binding](https://github.com/TrustedKeep/gocryptfs/blob/b80a94f/Documentation/phase-4-instance-binding.md)
- [MANPAGE.md](MANPAGE.md): heartbeat, binding and exit codes
- [file-format.md](file-format.md): on-disk format v3
- [Shared storage explainer](https://claude.ai/artifact/R565Bc81rv3nSuKTYiD6wg): Phase 3.5 diagrams

Release PRs, opened 2026-10-08, each from `feature/tkfs-v2`, merged in this order. tkutils #88 merged as v2.18.0, which keep, gatehouse and gocryptfs pin:

| Repo | Release PR | Base |
|---|---|---|
| tkutils | [#88](https://github.com/TrustedKeep/tkutils/pull/88) | `master` |
| keep | [#314](https://github.com/TrustedKeep/keep/pull/314) | `release/v2.16.0` |
| gatehouse | [#407](https://github.com/TrustedKeep/gatehouse/pull/407) | `release/v2.16.0` |
| gocryptfs | [#21](https://github.com/TrustedKeep/gocryptfs/pull/21) | `tkfs-v2` |

| Repo | Merged PRs into `feature/tkfs-v2` |
|---|---|
| gocryptfs | [#8](https://github.com/TrustedKeep/gocryptfs/pull/8), [#9](https://github.com/TrustedKeep/gocryptfs/pull/9), [#10](https://github.com/TrustedKeep/gocryptfs/pull/10), [#12](https://github.com/TrustedKeep/gocryptfs/pull/12), [#16](https://github.com/TrustedKeep/gocryptfs/pull/16), [#17](https://github.com/TrustedKeep/gocryptfs/pull/17), [#18](https://github.com/TrustedKeep/gocryptfs/pull/18), [#19](https://github.com/TrustedKeep/gocryptfs/pull/19), [#20](https://github.com/TrustedKeep/gocryptfs/pull/20) |
| tkutils | [#76](https://github.com/TrustedKeep/tkutils/pull/76), [#78](https://github.com/TrustedKeep/tkutils/pull/78), [#79](https://github.com/TrustedKeep/tkutils/pull/79), [#82](https://github.com/TrustedKeep/tkutils/pull/82), [#85](https://github.com/TrustedKeep/tkutils/pull/85), [#86](https://github.com/TrustedKeep/tkutils/pull/86), [#87](https://github.com/TrustedKeep/tkutils/pull/87) |
| keep | [#239](https://github.com/TrustedKeep/keep/pull/239), [#249](https://github.com/TrustedKeep/keep/pull/249), [#310](https://github.com/TrustedKeep/keep/pull/310), [#311](https://github.com/TrustedKeep/keep/pull/311), [#312](https://github.com/TrustedKeep/keep/pull/312), [#313](https://github.com/TrustedKeep/keep/pull/313) |
| gatehouse | [#354](https://github.com/TrustedKeep/gatehouse/pull/354), [#356](https://github.com/TrustedKeep/gatehouse/pull/356), [#403](https://github.com/TrustedKeep/gatehouse/pull/403), [#404](https://github.com/TrustedKeep/gatehouse/pull/404), [#405](https://github.com/TrustedKeep/gatehouse/pull/405), [#406](https://github.com/TrustedKeep/gatehouse/pull/406) |
