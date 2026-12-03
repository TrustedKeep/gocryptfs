File Format
===========

Empty files are stored as empty files.

Non-empty files contain a *Header* and one or more *Data blocks*.

Key-ring indices
----------------

The `KR` key-ring directory in the cipherdir root holds one entry per data key the filesystem has
ever been given, `KR/NNNNN` for ring index NNNNN: a JSON object `{KeyID, Ciphertext, CreatedAt}`, created
once with `link(2)` and never rewritten or removed, so mounts sharing the cipherdir never overwrite each
other. Rotation adds an entry and switches new writes to it; nothing already on disk is re-encrypted, so old
objects stay readable under the key that wrote them. One gateway KEK wraps every entry of a filesystem — it is
minted once, on the first generate, and every rotation names it again — so `KeyID` repeats across the whole
ring and never identifies an entry; `Ciphertext`, the wrapped data key, is what does. That repeated `KeyID` is
also the filesystem's **identity**: it is the id of the KEK, which is what the instance reports to the gateway
as its `KekID`, so `KR` and not `gocryptfs.conf` is where a filesystem's identity lives. Every entry
naming the same KEK is an invariant the ring is validated against at load. A mount refuses to start on a ring with
an index missing below the newest; a running `-sharedstorage` mount that learns past one serves everything
but what was written under it.

Rotation is triggered by the `-ctlsock` `Rotate` command, by a rekey the heartbeat carries back from the key
service, or by the active entry's op count: the encrypt operations performed under it, which each mount
records in its own shard `KR/ops/NNNNN.<mountID>` on the heartbeat timer and at unmount, and which are summed
over every mount. An entry's `CreatedAt` is the key service's time for its key, returned by the generate that
produced it and never taken from the local clock. The heartbeat reports the active entry's, and the key
service judges a pending rekey against it: any key created after the request satisfies it, and none before does.

`KR/format` records the config's format-defining fields at the first mount, and a writable mount whose config
disagrees is refused. `KR/xattr.lock` and `KR/nodes/<SHA-256 of NodeID>` are lock targets, the second warning
when two live writable `-sharedstorage` mounts share a NodeID, and `KR/.tmp.*` files are staging. `KR` and `gocryptfs.conf`
are the reserved names in the cipherdir root, and `-plaintextnames` reserves both.

Every encrypted object therefore carries an explicit **key-ring index**, a big-endian `uint16`,
which names the entry's file in `KR`. There is no trial decryption anywhere, and a missing
index is an error, never a default of 0. Entries are only ever added, never renamed.
A ring therefore holds at most 65,536 entries; a rotation into a full ring fails, and a larger ring
is refused at load.

| Object | Key | Where the index is |
|---|---|---|
| Regular file content | content | 2-byte prefix on each data block |
| Symlink target | content | 2-byte prefix inside the base64 blob |
| Xattr value | content | 2-byte prefix on the raw value |
| Filename | name (EME) | the directory's `gocryptfs.diriv` |
| Xattr name | name (EME) | the inode's `user.gocryptfs_keyidx.<n>` marker, see below |
| Long-name `.name` sidecar | name (EME) | inherits its directory's index |

Objects with no ciphertext carry no index: empty xattr values, empty symlink targets, zero-length
files, and all-zero (sparse) ciphertext blocks.

Xattr names carry their index on the inode rather than in the name: an empty backing xattr named
`user.gocryptfs_keyidx.<n>` (decimal), written by the inode's first encrypted xattr and never
changed. A filename is a property of a directory entry, but an xattr name is a property of an
*inode*, and a rename or a hard link moves or shares the inode without touching its xattrs, so no
location-derived index could address them. The index is in the marker's name because listing names
needs no read permission. `Listxattr` hides the marker; an inode with encrypted names and no marker,
or more than one marker, is corrupt.

Header
------

	 2 bytes header version (big endian uint16, currently 3)
	16 bytes file id

The header carries no key-ring index: each data block names its own.

Header version 3 is a TKFS-only format and is a hard break from upstream gocryptfs's version 2,
whose header has the same layout but whose blocks carry no key-ring index. Version 2 filesystems
are refused, not migrated.

gocryptfs.diriv
---------------

One per directory, in every mode except `-plaintextnames`:

	16 bytes IV (all-zero with -deterministic-names, random otherwise)
	 2 bytes key-ring index (big endian uint16)

A 16-byte file is an error, not "index absent, assume 0". The IV file is where the index for
filenames has to live: a filename *is* its ciphertext, and lookup runs the cipher forward, so the
reader must choose a key before it has anything to test. The directory's IV file is read and
cached before any name in that directory is encrypted.

`-deterministic-names` writes the file too, with the all-zero IV that mode implies, purely so the
index has a carrier. `-plaintextnames` has no diriv at all, and needs none: xattr names are the only
EME-encrypted objects left in that mode, and they carry their index on the inode.

The root diriv is created by the **first mount**, not by `-init`: `-init` never contacts the key
service, so there is no ring yet and no index to write. It is written before the ring, so a ring on disk
implies a root diriv. A malformed leftover with no ring is replaced by the next first mount; a
`-sharedstorage` mount refuses it instead, until it is removed.

Symlink target
--------------

	base64( key-ring index 2B || nonce 12B || ciphertext || tag 16B )

The index is inside the base64 so the stored target stays a single token with no separator to
parse. The empty target is stored as the empty string and carries no index.

Xattr value
-----------

	key-ring index 2B || nonce 12B || ciphertext || tag 16B

Raw bytes, not base64. The empty value is stored empty and carries no index.

Data block, default AES-GCM mode
--------------------------------

	 2 bytes key-ring index (big endian uint16)
	12 bytes GCM IV (nonce), random
	1-4096 bytes encrypted data
	16 bytes GHASH

Overhead = (2+12+16)/4096 = 0.73 %

Every block is sealed under the write key of the moment and names it. A write re-seals each block
it touches, including the one a read-modify-write merges into, under the current key; blocks it
does not touch keep theirs. After a rotation a file can therefore hold blocks under several keys,
all readable and only the newest written to.

The key-ring index is deliberately **not** covered by the AEAD's associated data: the
authentication tag already binds the key that was actually used, so authenticating the selector
would add nothing.

The IV is drawn by Go's `cipher.NewGCMWithRandomNonce`, the only GCM construction the Go FIPS 140-3
module approves; NIST SP 800-38D allows 2^32 such IVs per key. Symlink targets and xattr values use
the same 12-byte IV. A config from the earlier 128-bit IVs carries the `GCMIV128` feature flag,
which this version does not know, so it refuses that filesystem.

Data block, XChaCha20-Poly1305
------------------------------

Enabled via `-init -xchacha`. Symlink targets and xattr values carry its 24-byte nonce.

	 2 bytes key-ring index (big endian uint16)
	24 bytes nonce
	1-4096 bytes encrypted data
	16 bytes Poly1305 tag

Overhead = (2+24+16)/4096 = 1.03 %

Examples
========

0-byte file (all modes)
-----------------------

	(empty)

Total: 0 bytes

1-byte file, AES-GCM mode
-------------------------

	Header     18 bytes
	Data block 31 bytes

Total: 49 bytes

5000-byte file, AES-GCM mode
----------------------------

	Header       18 bytes
	Data block 4126 bytes
	Data block  934 bytes

Total: 5078 bytes

1-byte file, XChaCha20-Poly1305 mode
------------------------------------

	Header     18 bytes
	Data block 43 bytes

Total: 61 bytes

5000-byte file, XChaCha20-Poly1305 mode
---------------------------------------

	Header       18 bytes
	Data block 4138 bytes
	Data block  946 bytes

Total: 5102 bytes

See Also
========

https://nuetzlich.net/gocryptfs/forward_mode_crypto/ / https://github.com/rfjakob/gocryptfs-website/blob/master/docs/forward_mode_crypto.md
