% GOCRYPTFS(1)
% github.com/rfjakob
% Aug 2017

NAME
====

gocryptfs - create or mount an encrypted filesystem

SYNOPSIS
========

#### Initialize new encrypted filesystem
`gocryptfs -init [OPTIONS] CIPHERDIR`

#### Mount
`gocryptfs [OPTIONS] CIPHERDIR MOUNTPOINT [-o COMMA-SEPARATED-OPTIONS]`

#### Unmount
`fusermount -u MOUNTPOINT`

#### Check consistency
`gocryptfs -fsck [OPTIONS] CIPHERDIR`

#### Show filesystem information
`gocryptfs -info [OPTIONS] CIPHERDIR`

DESCRIPTION
===========

gocryptfs is an encrypted overlay filesystem written in Go.
Encrypted files are stored in CIPHERDIR, and a plain-text
view can be presented by mounting the filesystem at MOUNTPOINT.

gocryptfs was inspired by encfs(1) and strives to fix its
security issues while providing good performance.

ACTION FLAGS
============

Unless one of the following *action flags* is passed, the default
action is to mount a filesystem (see SYNOPSIS).

#### -fsck
Check CIPHERDIR for consistency. If corruption is found, the
exit code is 26. Like a mount, it unwraps every key-ring entry, and an entry
that fails ends it with a mount's exit code. It refuses a filesystem mounted on
the same host with exit code 32, but cannot see a mount on another host sharing
the storage.

#### -h, -help
Print a short help text that shows the more-often used options.

#### -hh
Long help text, shows all available options.

#### -info
Pretty-print the contents of the config file in CIPHERDIR for
human consumption, stripping out sensitive data.

Example:

    $ gocryptfs -info my_cipherdir
    FeatureFlags:      DirIV EMENames LongNames Raw64

There is no key material to strip: the wrapped data keys live in the `KR`
key-ring directory in the cipherdir, not in the config.

#### -init
Initialize encrypted directory.

#### -speed
Run crypto speed test. Benchmark Go's built-in AES-GCM, the default content
cipher, against XChaCha20-Poly1305 (see `-xchacha`). AES-GCM is marked as the
one selected by default.

#### -version
Print version and exit. The output contains three fields separated by ";".
Example: "gocryptfs v1.1.1-5-g75b776c; go-fuse 6b801d3; 2016-11-01 go1.7.3".
Field 1 is the gocryptfs version, field 2 is the version of the go-fuse
library, field 3 is the compile date and the Go version that was
used.

INIT OPTIONS
============

Available options for `-init` are listed below. Usually, you don't need any.
Defaults are fine.

#### -deterministic-names
Disable file name randomisation. This can prevent sync conflicts when
synchronising files, but leaks information about identical file names across
directories
("Identical names leak" in https://nuetzlich.net/gocryptfs/comparison/#file-names ).

`gocryptfs.diriv` files are still created, with an all-zero IV instead of a random one.
The file also carries the key-ring index of the key that directory's names are encrypted
under, which is what lets key rotation apply to filenames, so it cannot be omitted. As a
consequence the leak is bounded by the key: after a rotation, the same plaintext name in
two directories created under different keys encrypts to two different ciphertext names.

The resulting `gocryptfs.conf` has "DirIV" missing from "FeatureFlags", which now means
"the IV is fixed-zero" rather than "no diriv files exist".

#### -devrandom
Obsolete and ignored on gocryptfs v2.2 and later.

See https://github.com/rfjakob/gocryptfs/commit/f3c777d5eaa682d878c638192311e52f9c204294
and https://github.com/rfjakob/gocryptfs/issues/596 for background info.

#### -gateway-host string
Host:port of the TrustedGateway's TKFS data-key listener, by default this
host's IP on port 7083. It is recorded in `gocryptfs.conf`, and every mount
uses the recorded one.

#### -longnamemax

    integer value, allowed range 62...255

Hash file names that (in encrypted form) exceed this length. The default
is 255, which aligns with the usual name length limit on Linux and
provides best performance.

However, online storage may impose lower limits on file name and/or
path length. In this case, setting -longnamemax to a lower value
can be helpful.

The lower the value, the more extra `.name` files
must be created, which slows down directory listings.

Values below 62 are not allowed as then the hashed name
would be longer than the original name.

Example:

    -longnamemax 100

#### -mock-aws
Prove a fixed, fake EC2 instance instead of reading the instance metadata
service, for development. It is recorded in `gocryptfs.conf`; see INSTANCE
BINDING.

#### -mock-kms
Keep the keys in a local mock key store instead of the key service, for
development and testing only: the store holds the keys in plaintext, and a mount
has no heartbeat, revocation or rekey. A filesystem created with it mounts only
when `-mock-kms` is given again.

#### -plaintextnames
Do not encrypt file names and symlink targets.

#### -raw64
Use unpadded base64 encoding for file names. This gets rid of the
trailing "\\=\\=". Default true.

Note this flag has no effect in TKFS: every filesystem is created with the
Raw64 feature flag set, and a mount takes the encoding from the config file
rather than from the command line. Upstream keeps it reachable for config-less
mounts (`-masterkey`, `-zerokey`), neither of which exists here, so there is no
path on which it can matter. It is kept for upstream parity.

#### -search
Get the keys from TrustedSearch's key service, keep or Nexus, with the
credentials TrustedSearch writes to its ramdisk, instead of from a gateway.
TrustedSearch creates its index filesystem with it. It is recorded in
`gocryptfs.conf`.

#### -xchacha
Use XChaCha20-Poly1305 file content encryption. This should be much faster
than AES-GCM on CPUs that lack AES acceleration.

Run `gocryptfs -speed` to find out if and how much faster.

FIPS mode refuses it with exit code 38; see FIPS MODE.

MOUNT OPTIONS
=============

Available options for mounting are listed below. Usually, you don't need any.
Defaults are fine.

#### -acl
Enable ACL enforcement. When you want to use ACLs, you must enable this
option.

#### -allow_other
By default, the Linux kernel prevents any other user (even root) to
access a mounted FUSE filesystem. Settings this option allows access for
other users, subject to file permission checking. Only works if
user_allow_other is set in /etc/fuse.conf. This option is equivalent to
"allow_other" plus "default_permissions" described in fuse(8).

#### -badname string
When gocryptfs encounters a "bad" file name (cannot be decrypted or decrypts
to garbage), a warning is logged and the file is hidden from the
plaintext view.

With the `-badname` option, you can select "bad" file names that should
still be shown in the plaintext view instead of hiding them. Bad files
will get ` GOCRYPTFS_BAD_NAME` appended to their name.

Glob pattern. Can be passed multiple times for multiple patterns.

Examples:

Dropbox sync conflicts:

    -badname '*conflicted copy*'

Syncthing sync conflicts:

    -badname '*.sync-conflict*'

Show all invalid filenames:

    -badname '*'

Names under a key-ring index this mount holds no key for are not bad names:
listing their directory fails with EIO, with or without `-badname`.

#### -context string
Set the SELinux context. See mount(8) for details.

This option was added for compatibility with xfstests which sets
this option via `-o context="system_u:object_r:root_t:s0"`.

Only works when mounting as root, otherwise you get this error from fusermount3:

    fusermount3: unknown option 'context="system_u:object_r:root_t:s0"'

#### -ctlsock string
Create a control socket at the specified location. The socket can be
used to decrypt and encrypt paths inside the filesystem, and to trigger
a key rotation (send `{"Rotate": true}`; the reply carries the new
`KeyIdx`; refused on a "-ro" mount). When using
this option, make sure that the directory you place the socket in is
not world-accessible. For example, `/run/user/UID/my.socket` would
be suitable.

#### -dev, -nodev
Enable (`-dev`) or disable (`-nodev`) device files in a gocryptfs mount
(default: `-nodev`). If both are specified, `-nodev` takes precedence.
You need root permissions to use `-dev`.

#### -exec, -noexec
Enable (`-exec`) or disable (`-noexec`) executables in a gocryptfs mount
(default: `-exec`). If both are specified, `-noexec` takes precedence.

#### -fg, -f
Stay in the foreground instead of forking away.
For compatibility, "-f" is also accepted, but "-fg" is preferred.

Unless `-notifypid` is also passed, the logs go to stdout and stderr
instead of syslog.

#### -force_owner string
If given a string of the form "uid:gid" (where both "uid" and "gid" are
substituted with positive integers), presents all files as owned by the given
uid and gid, regardless of their actual ownership. Implies "allow_other".

This is rarely desired behavior: One should *usually* run gocryptfs as the
account which owns the backing-store files, which should *usually* be one and
the same with the account intended to access the decrypted content. An example
of a case where this may be useful is a situation where content is stored on a
filesystem that doesn't properly support UNIX ownership and permissions.

#### -forcedecode
Obsolete and ignored on gocryptfs v2.2 and later.

See https://github.com/rfjakob/gocryptfs/commit/d023cd6c95fcbc6b5056ba1f425d2ac3df4abc5a
for what it was and why it was dropped.

#### -fsname string
Override the filesystem name (first column in df -T). Can also be
passed as "-o fsname=" and is equivalent to libfuse's option of the
same name. By default, CIPHERDIR is used.

#### -fusedebug
Enable fuse library debug output.

#### -gateway-cert-dir string
Directory holding the mTLS material for the gateway: `client.cert.pem` and
`client.key.pem`, this host's client certificate and key, and `gateway-ca.cert.pem`,
the CA that signed the gateway's certificate (TrustedKMS UI: Configuration >
Certificates > Intermediate Certificate Authority > Download CA). Required to mount or
check a filesystem that uses a gateway.

#### -health-check-port int
Serve an HTTP liveness endpoint on this port (default 8002); any request gets
200 OK once the filesystem is mounted and ready, and 503 Service Unavailable
while it is suspended (see KEY-SERVICE HEARTBEAT). **The mount fails if the port
cannot be bound**, because a mount nobody can probe is invisible to whatever is
supervising it, and the usual cause is another mount on the same host holding it.

0 means unset and uses the default, exactly as if the flag were absent. Pass a
**negative** value to disable the endpoint, which is what you want when stacking
several mounts on one host.

#### -i duration, -idle duration
Only for forward mode: automatically unmount the filesystem if it has been idle
for the specified duration. Durations can be specified like "500s" or "2h45m".
0 (the default) means stay mounted indefinitely.

When a process has open files or its working directory in the mount,
this will keep it not idle indefinitely.

#### -kernel_cache
Enable the kernel_cache option of the FUSE filesystem, see fuse(8) for details.

#### -ko
Pass additional mount options to the kernel (comma-separated list).
FUSE filesystems are mounted with "nodev,nosuid" by default. If gocryptfs
runs as root, you can enable device files by passing the opposite mount option,
"dev", and if you want to enable suid-binaries, pass "suid".
"ro" (equivalent to passing the "-ro" option) and "noexec" may also be
interesting. For a complete list see the section
`FILESYSTEM-INDEPENDENT MOUNT OPTIONS` in mount(8). On MacOS, "local" enables volume-based trash
if you have `.Trashes` folder in the root of your volume (might need to be manually created)
note, though, that "local" is marked as "experimental" in [osxfuse](https://github.com/osxfuse/osxfuse/wiki/Mount-options#local);
"noapplexattr", "noappledouble" may also be interesting.

Note that unlike "-o", "-ko" is a regular option and must be passed BEFORE
the directories. Example:

    gocryptfs -ko noexec /tmp/foo /tmp/bar

#### -longnames
Store names that are longer than 175 bytes in extra files (default true).

Upstream uses this flag only to recover very old filesystems (gocryptfs v0.8 and earlier) with
`-masterkey`, which this fork does not have. It has no effect here, and is kept for upstream parity.

#### -node-id string
Identify this mount to the key service, which records it and lets an
administrator block by it. "-init" records a NodeID in the config (a random one
by default), and a mount uses that unless "-node-id" overrides it.

Give every mount of a cipherdir running at the same time its own NodeID, or the
key service sees them as one instance. A writable mount using a live writable
mount's NodeID is refused (**exit code 37**), with or without "-sharedstorage";
a read-only mount is not checked. On NFS the NFS server holds that lock, and
after the host holding it crashes or loses the network it can keep refusing the
NodeID until that host's lease expires (90 seconds by default).

#### -nodev
See `-dev, -nodev`.

#### -noexec
See `-exec, -noexec`.

#### -nofail
Having the `nofail` option in `/etc/fstab` instructs `systemd` to continue
booting normally even if the mount fails (see `man systemd.fstab`).

The option is ignored by `gocryptfs` itself and has no effect outside `/etc/fstab`.

#### -nonempty
Allow mounting over non-empty directories. FUSE by default disallows
this to prevent accidental shadowing of files.

#### -noprealloc
Disable preallocation before writing. By default, gocryptfs
preallocates the space the next write will take using fallocate(2)
in mode FALLOC_FL_KEEP_SIZE. The preallocation makes sure it cannot
run out of space in the middle of the write, which would cause the
last 4kB block to be corrupt and unreadable.

On ext4, preallocation is fast and does not cause a
noticeable performance hit. Unfortunately, on Btrfs, preallocation
is very slow, especially on rotational HDDs. The "-noprealloc"
option gives users the choice to trade robustness against
out-of-space errors for a massive speedup.

For benchmarks and more details of the issue see
https://github.com/rfjakob/gocryptfs/issues/63 .

#### -nosuid
See `-suid, -nosuid`.

#### -nosyslog
Diagnostic messages are normally redirected to syslog once gocryptfs
daemonizes. This option disables the redirection and messages will
continue be printed to stdout and stderr.

#### -notifypid int
Send USR1 to the specified process after successful mount. This is
used internally for daemonization.

#### -one-file-system
Don't cross filesystem boundaries (like rsync's `--one-file-system`).
Mountpoints will appear as empty directories.

Limitation: Mounted single files (yes this is possible) are NOT hidden.

#### -rotate-op-threshold int
Encrypt operations under one data key before the mount rotates to a fresh one
(default 1073741824, i.e. 2^30, which is roughly 4.4 TB at the default 4 KiB
block size). Each mount persists its count in the key ring, and the counts of
every mount of the filesystem are summed against the active entry, so the
budget spans mounts rather than restarting with each one. It is checked on the
heartbeat timer and once before the filesystem is served, so a count earlier
mounts left at or past the threshold rotates before this one writes anything.
It is flushed once more at unmount so a mount shorter than one interval still
contributes what it spent; that final flush never rotates.

Every write is under the *current* key, so the count covers all of them. Rotation
is additive — a new key is appended to the ring and nothing already written is
re-encrypted — so a file written before a rotation keeps its untouched blocks under
the old key, while every block a later write touches is sealed under the new one.

0 means unset and uses the default; there is no value that disables automatic
rotation. A negative value or one above the default is a usage error. `-ro`
suppresses it, because a read-only mount performs no encrypt operations and may
not write the cipherdir.

**Failing to keep the count suspends the mount** (see KEY-SERVICE HEARTBEAT)
rather than carrying on under a key whose budget nothing can account for:
either the counter could not be persisted, or the threshold rotation failed,
three intervals in a row. A refusal, a new key wrapped under a KEK other than
the filesystem's, or a key ring that cannot take or persist the new key,
suspends it at once. The usual causes are an unreachable gateway
and an unwritable cipherdir. Before mounting, the same failures end the mount
(**exit code 34**, or 33 for a refusal, 35 for a `-sharedstorage` refusal).

#### -rw, -ro
Mount the filesystem read-write (`-rw`, default) or read-only (`-ro`).
If both are specified, `-ro` takes precedence.

#### -sharedstorage
Enable work-arounds so gocryptfs works better when the backing
storage directory is concurrently accessed by multiple gocryptfs
instances.

It makes changes to the backing storage show up as soon as the storage shows
them, and lets several mounts share it (see below). In detail:

1. Disable stat() caching so changes to the backing storage show up
   immediately.
2. Disable hard link tracking, as the inode numbers on the backing
   storage are not stable when files are deleted and re-created behind
   our back. This would otherwise produce strange "file does not exist"
   and other errors.

When "-sharedstorage" is active, performance is reduced and hard
links cannot be created.

Even with this flag set, you may hit occasional problems. Running
gocryptfs on shared storage does not receive as much testing as the
usual (exclusive) use-case. Please test your workload in advance
and report any problems you may hit.

With it, several gocryptfs processes may mount one cipherdir at once, on one
host or on several hosts sharing the storage. Each picks up keys the others
rotate to, within 10 seconds or as soon as it meets one. On NFS, the client's
own caches still apply: a name another host renamed or removed can still be
stat'ed for up to a minute, though directory listings are current (see nfs(5),
acdirmax and lookupcache). Until a mount can
unwrap the newest one it writes under the previous key, which every mount holds,
and a rekey or op-counter rotation it is due fails as any failed rotation does.
Concurrent writes to *different* files are safe; concurrent writes to the *same*
file are not. Upstream gocryptfs v2.7.0 makes them safe with byte-range locks
(https://github.com/rfjakob/gocryptfs/issues/754), which arrive here with the
next upstream merge. A fix not yet in an upstream release stops a truncate that
grows an emptied file from replacing its header, which left the other mounts'
later writes to it unreadable
(https://github.com/rfjakob/gocryptfs/commit/0363a138f8125604d75d9ca84be4092482b622df);
it arrives with the upstream release that includes it.

Every mount of the cipherdir must pass "-sharedstorage": a mount without it is
refused next to any other on the same host, and refuses them (exit code 32).
A writable mount needs Linux, and backing storage with hard links, which it
probes at mount. gocryptfs does not check the filesystem type, and cannot probe
two more things the storage must give every mount: a link(2) that refuses a
name another mount already created, without which two mounts can claim one
key-ring entry and lose what one of them writes; and, for encrypted extended
attributes, byte-range locks and inode numbers that every mount shares, without
which two mounts setting a file's first xattr at once can leave its xattrs
failing with EIO. AWS EFS provides the first and has no xattrs. It also needs a
config file of the same format as the other mounts' (a read-only mount only
warns). Give each mount its own NodeID (see "-node-id"): a writable mount
reusing a live one's is refused. On one host each also needs its own "-ctlsock"
path and "-health-check-port".

Without "-sharedstorage", a mount that finds a key-ring entry it did not write,
which another host sharing the storage published, is suspended until it is
remounted rather than adopting it. A writable mount that cannot take its lock
on the cipherdir at all fails.

It cannot be used with instance binding, which pins a filesystem to one
machine. A gateway that requires binding refuses a `-sharedstorage` mount: at
mount with **exit code 35**, and a running mount whose heartbeat, rekey or
op-counter rotation reaches such a gateway, for example behind a load balancer
or after a gateway restart, is suspended; a refused `-ctlsock` `Rotate` only
returns the error. `-search` and `-mock-kms` mounts are never refused for it.

More info: https://github.com/rfjakob/gocryptfs/issues/156

#### -suid, -nosuid
Enable (`-suid`) or disable (`-nosuid`) suid and sgid executables in a gocryptfs
mount (default: `-nosuid`). If both are specified, `-nosuid` takes precedence.
You need root permissions to use `-suid`.

COMMON OPTIONS
==============

Options that apply to more than one action are listed below.
Each options lists where it is applicable. Again, usually you
don't need any.

#### -config string
Use specified config file instead of `CIPHERDIR/gocryptfs.conf`.

Applies to: all actions that use a config file: mount, `-fsck`, `-info`, `-init`.

#### -cpuprofile string
Write cpu profile to specified file.

Applies to: all actions.

#### -d, -debug
Enable debug output.

Applies to: all actions.

#### -extpass CMD [-extpass ARG1 ...]
Accepted for compatibility with upstream gocryptfs and ignored. TKFS asks for
no password: the key service wraps and unwraps the data key, so gocryptfs never
runs the program. `-extpass` and `-passfile` together still fail with exit
code 1.

Applies to: all actions.

#### -memprofile string
Write memory profile to the specified file. This is useful when debugging
memory usage of gocryptfs.

Applies to: all actions.

#### -o COMMA-SEPARATED-OPTIONS
For compatibility with mount(1), options are also accepted as
"-o COMMA-SEPARATED-OPTIONS" at the end of the command line.
For example, "-o q,nosyslog" is equivalent to passing "-q -nosyslog".

Note that you can only use options that are understood by gocryptfs
with "-o". If you want to pass special flags to the kernel, you should
use "-ko" (*k*ernel *o*ption). This is different in libfuse-based
filesystems, that automatically pass any "-o" options they do not
understand along to the kernel.

Example:

    gocryptfs /tmp/foo /tmp/bar -o q,nosyslog

Applies to: all actions.

#### -passfile FILE [-passfile FILE2 ...]
Accepted for compatibility with upstream gocryptfs and ignored, like
`-extpass`: gocryptfs never reads the file.

Applies to: all actions.

#### -q, -quiet
Quiet - silence informational messages.

Applies to: all actions.

#### -trace string
Write execution trace to file. View the trace using "go tool trace FILE".

Applies to: all actions.

#### -wpanic
When encountering a warning, panic and exit immediately. This is
useful in regression testing.

Applies to: all actions.

#### \-\-
Stop option parsing. Helpful when CIPHERDIR may start with a
dash "-".

Applies to: all actions.

EXAMPLES
========

### Init

Create an encrypted filesystem in directory "mydir.crypt", mount it on "mydir":

	mkdir mydir.crypt mydir
	gocryptfs -init mydir.crypt
	gocryptfs mydir.crypt mydir

### Mount

Mount the encrypted filesystem in "/home/joe.crypt" on "/home/joe.plain":

	mkdir /home/joe.plain
	gocryptfs /home/joe.crypt /home/joe.plain

### fstab

Adding this line to `/etc/fstab` will mount `/tmp/cipher` to `/tmp/plain` on boot. Use `sudo mount -av` to test the line without having
to reboot. Adjust the gocryptfs path acc. to the output of the command `which gocryptfs`.
Do use the `nofail` option to prevent an unbootable system if the gocryptfs mount fails (see
the `-nofail` option for details).

    /tmp/cipher /tmp/plain fuse./usr/local/bin/gocryptfs nofail,allow_other 0 0

ENVIRONMENT VARIABLES
=====================

### NO_COLOR

If `NO_COLOR` is set (regardless of value), colored output is disabled (see https://no-color.org/).

KEY-SERVICE HEARTBEAT
=====================

A mount reports itself to its key service every five minutes — the
TrustedGateway by default; under `-search`, keep, or Nexus when the
TrustedSearch ramdisk selects it. The heartbeat
registers the instance, the key-ring index it is writing under and the key
service's creation time for that key, carries back
any rekey an operator has asked for, is how the key service tells it that its
authorization is gone, and is what paces the `-rotate-op-threshold` counter
flush. The interval is not configurable: it sets the window a revoked instance
can keep serving for, and that is not a knob. The heartbeat does not wait on the
storage under CIPHERDIR: key-ring work that has not finished within 20 seconds
is left running, the heartbeat goes out, and each interval in which that work is
still running counts as a failed rotation; before mounting, a rekey left that way
ends the mount (**exit code 34**).

**Rekeying is pulled, not pushed.** An operator asks the gateway, and the
instance collects the request on its next heartbeat and rotates. The request is
complete once the instance reports a newer key than it had when the request was
made; a rotation it makes after the request for another reason, such as the
`-ctlsock` `Rotate` command or the op counter, completes it too. Nothing dials
the mount, so it listens on no inbound port for this. A rekey that arrives
while the instance is down is collected when it returns. A rotation that cannot
get a new key is retried at the next heartbeat; three failures in a row suspend
the mount rather than leaving it writing under a key it was told to stop using.
A refusal suspends it at once, as does a new key wrapped under a KEK other than
the filesystem's, or a key ring that cannot take or persist the new key. `-ro`
suppresses the rotation, as it does the op counter's, and the request stays
pending for a writable mount.

**The first heartbeat is sent before anything is mounted.** A key service that
refuses it, or rejects the instance's token, fails the mount outright (**exit
code 33**), with no mountpoint ever attached. Anything else is tried up to
four times, five seconds apart, with no retry starting after 45 seconds. A key service still
unreachable, or still answering 404 for the route, then fails the mount with
**exit code 36**, or 33 if it was rejecting the instance's certificate. The
key-ring unwrap, or a first mount's key generation, comes first: a refusal or
rejected credentials there is also exit code 33, not retried, and any other
failure is an outage, exit code 36, after three tries for an unwrap. Every
retained key-ring entry must unwrap, or the mount fails. A key
service that cannot answer a heartbeat cannot revoke this instance either, so it
does not get to serve one. A rekey that heartbeat brings back is carried out
before the filesystem is served.

Once mounted, a refusal — a blocklist entry naming the instance, its DN
removed from the ACL (gateway mounts only; `-search` has no ACL), or its
certificate's subject removed from Nexus's `[search] systemsubjects` (Nexus
mounts only) — suspends the mount on the heartbeat that carries it. Merely
*failing to reach* the key service is survivable twice, and the third
consecutive failure suspends it too. A 404 or 501 counts as failing to reach it
(under `-search`, only when every host answers so), and so does a keep node
that is still unsealing, which answers with a redirect to its unseal page. Removing the instance's CA from the gateway's trust set is one of those failures, not a refusal: the TLS handshake
fails, so it takes three heartbeats. A heartbeat the key service answers but
cannot record also counts as a failure, not as a success: revocation acts
through that record, so a mount missing from it is one nobody can stop.

**A running mount is never unmounted by the key service.** An unmounted
mountpoint is an ordinary directory, and anything a writer put there would land
on the local disk unencrypted. Suspended, the mount stays up and keeps its
heartbeat, but every operation on it fails with EACCES ("Permission denied"),
`stat` and `statfs` of the mountpoint included, so clients can tell something is
wrong, and the `-health-check-port` endpoint answers 503. So do the `-ctlsock` `EncryptPath` and `DecryptPath` commands; only
closing and syncing files already open, and saving what a program already wrote
into a memory-mapped file, still work. It resumes at the end of the
first interval whose heartbeat is answered, unless a demanded rotation was
refused in it or has failed three intervals in a row, stalled key-ring work
included, and reports a mount to the key service as it does. So unblocking an instance, re-allowing its DN or ending
an outage brings it back within one interval, with no remount. A mount
suspended because another host changed its key ring (see `-sharedstorage`)
resumes only when remounted. Suspending also
has the kernel drop the cached pages of files still open, so a memory mapping
made before it fails (SIGBUS) instead of reading or changing them. Until a
file's pages are dropped, which normally takes milliseconds, a mapping can still
change them.

Suspension cannot cover the times nothing is mounted: before the first mount,
after a crash or a failure before mounting, and after a stop or an `-idle`
unmount, the mountpoint is an ordinary directory again. Make it immutable while
it is empty (`chattr +i MOUNTPOINT`, as root) so that writes into it fail instead
of landing on the local disk unencrypted; mounting over it still works.

**The process outlives the unmount** by up to about five seconds while it
reports the unmount to the key service, holding CIPHERDIR's key ring and, for a
writable mount, its NodeID locked so that a remount cannot overtake the report.
Anything that detaches or reformats the storage under CIPHERDIR, such as a
script or a volume driver, must wait for the process to exit, not only for the
unmount to return.

`-mock-kms` is the one mount with no heartbeat, and so neither revocation nor
rekeying. A filesystem created with `-mock-kms`, which keeps plaintext keys on
local disk, mounts only when `-mock-kms` is given again (otherwise exit code 1).

INSTANCE BINDING
================

Every call to the gateway carries this machine's EC2 instance-identity
document, signed by AWS with RSA-2048 (the instance metadata service's
`rsa2048` signature), read on the first call and kept for the mount's life.
Once an operator has given the key service AWS's signing certificate for the
region, a gateway configured to require binding pairs each filesystem with
the first EC2 instance to mount it through such a gateway, and
refuses every call not from that instance, so a copied cipherdir and client
certificate stop working anywhere else. Only a mount pairs: such a gateway
refuses an unpaired filesystem's heartbeat and rotation, so a mount already
running when binding is turned on is suspended at its next heartbeat and must
be remounted by hand, which pairs it. A gateway that does
not require binding pairs nothing. `-search` mounts reach keep, or Nexus when
the TrustedSearch ramdisk selects it, without a gateway; they send no document
and are never paired.

Off EC2 there is no document: the mount warns once and carries on. A gateway
that requires binding refuses such a mount, and one on any instance but its
own: with **exit code 33** at mount, or by suspending it on the next heartbeat.
It refuses a `-sharedstorage` mount the same way, with **exit code 35** at
mount. A pairing cannot be moved, so a filesystem moved to a new instance is
refused there until an administrator
forgets the instance in the gateway; its next mount then pairs it with the new
instance. Forgetting a mounted instance suspends that mount at its next
heartbeat, and remounting it pairs it again. Containers need IMDSv1,
or IMDSv2 with a hop limit of 2 or more.

With `-mock-aws` (given at `-init`) the mount proves a fixed, fake instance
signed by a test key instead, which only a key service given that test key's
certificate accepts.

FIPS MODE
=========

A binary runs in FIPS mode when it is built with `GOFIPS140`, unless run with
`GODEBUG=fips140=off`, or when it is run with `GODEBUG=fips140=on` or
`GODEBUG=fips140=only`.

A mount cannot run under `fips140=only`: every key service call fails, because
the data key's transit wrap uses AES-GCM with a caller-supplied nonce, which
that setting refuses.

In FIPS mode, file content is encrypted only with AES-GCM, which the FIPS 140-3
module approves. It does not approve XChaCha20-Poly1305, so `-init -xchacha` is
refused, and so are a mount and `-fsck` of a filesystem created with it, with
**exit code 38**. `-speed` shows it as N/A.

FIPS mode approaches FIPS 140-3 compliance but does not reach it. File names
(unless created with `-plaintextnames`) and xattr names are encrypted with EME, a
wide-block mode built on AES that FIPS 140-3 does not approve.

EXIT CODES
==========

0: success  
6: CIPHERDIR is not an empty directory (on "-init")  
10: MOUNTPOINT is not an empty directory  
23: could not read gocryptfs.conf  
24: could not write gocryptfs.conf  
26: fsck found errors  
31: the health-check port could not be bound  
32: another process on this host is already using the filesystem, and one of the two is a mount without -sharedstorage or a -fsck run  
33: before mounting, the key service refused this instance or rejected its credentials  
34: before mounting, the key operation counter could not be persisted, or a rotation failed other than by a refusal — the op threshold's or a rekey's  
35: before mounting, a gateway that requires instance binding refused this `-sharedstorage` mount  
36: before mounting, the first heartbeat, a key-ring unwrap or a first mount's key generation failed other than by a refusal  
37: another writable mount of the filesystem, on this host or another sharing its storage, is using this mount's NodeID  
38: the binary runs in FIPS mode, and `-init -xchacha` or the filesystem asked for XChaCha20-Poly1305  
other: please check the error message

Once mounted, none of these end the mount; it is suspended instead. A systemd
unit should set `RestartPreventExitStatus=33 35 38`, so a mount refused at start is
not restarted into the same answer, and `SuccessExitStatus=15`, the exit code of a
mount SIGTERM unmounted. The `trustedkeep-tkfsv2` package's `tkfsv2.service` sets both.

See also: https://github.com/rfjakob/gocryptfs/blob/master/internal/exitcodes/exitcodes.go

BUGS
====

### Dash duplication

gocryptfs v2.1 switched to the `pflag` library for command-line parsing
to support flags and positional arguments in any order. To stay compatible
with single-dash long options like `-config`, an ugly hack was added:
The command line is preprocessed, and all single-dash options are converted to
double-dash.

Unfortunately, this means that a flag value that starts with a dash is
converted too: in

    gocryptfs -fsname -X CIPHERDIR MOUNTPOINT

gocryptfs transforms the `-X` to `--X`, and names the filesystem `--X`.

Please use

    gocryptfs -fsname=-X CIPHERDIR MOUNTPOINT

to work around this bug.

SEE ALSO
========
mount(2) fuse(8) fallocate(2) encfs(1) gitignore(5)
