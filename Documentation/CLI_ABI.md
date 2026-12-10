Stable CLI ABI
==============

If you want to call gocryptfs from your script or app, this is the
stable ABI.

General
-------

1. gocryptfs reads no password. The key service wraps and unwraps the
   data key, so nothing has to be piped to gocryptfs. `-extpass` and
   `-passfile` are accepted for compatibility with upstream gocryptfs
   and ignored.
2. Always pass "--" after the options. This prevents a CIPHERDIR that
   starts with a dash ("-") to wreak havoc.
3. Use "-q" to get rid of all informational messages. Only error
   messages (if any) will be printed to stderr (capture it!).
4. Check the exit code of gocryptfs. 0 is success, anything else is an
   error and details about that error will have been printed to stderr.

Initialize Filesystem
---------------------

#### Bash example

    $ gocryptfs -init -q -- CIPHERDIR

#### Notes

1. The CIPHERDIR directory must exist and be empty.
2. `-init` writes no key: the first mount generates the data key.

#### Exit Codes

* 0 = success
* 6 = CIPHERDIR is invalid: not an empty directory
* 24 = could not create gocryptfs.conf
* 38 = `-xchacha` was given to a binary running in FIPS mode
* other = please inspect the message

Mount
-----

#### Bash example

    $ gocryptfs -q -- CIPHERDIR MOUNTPOINT

#### Notes

1. The MOUNTPOINT directory must exist and be empty.

#### Exit Codes

* 0 = success
* 10 = MOUNTPOINT is not an empty directory or contains CIPHERDIR
* 23 = gocryptfs.conf could not be opened (does not exist, is unreadable, ...)
* 32 = the filesystem is already mounted by another gocryptfs process
* 33 = the key service refused this instance or rejected its credentials
* 35 = a gateway that requires instance binding refused this `-sharedstorage` mount
* 36 = the first heartbeat, a key-ring unwrap or a first mount's key generation failed other than by a refusal
* 37 = another writable mount of the filesystem is using this mount's NodeID
* 38 = the filesystem uses XChaCha20-Poly1305, and the binary runs in FIPS mode
* other = please inspect the message

The EXIT CODES section of [MANPAGE.md](MANPAGE.md) lists every exit code a
mount can return.

Further Reading
---------------

Additional exit codes that are unlikely to occur are defined in
[exitcodes.go](../internal/exitcodes/exitcodes.go).
