<div style="display: none;">
---
title: "TKFS Administrator Guide"
author: ["Two Six Technologies"]
date: December 15, 2026
titlepage: true
titlepage-text-color: "FFFFFF"
titlepage-background: "images/trustedkeep-encryption-twosix-cover-2026.png"
titlepage-rule-height: 0
toc-own-page: true
papersize: letter
header-right: TKFS dev
---
</div>

## Legal Notices

Copyright © 2026 Two Six Labs Holdings, Inc.

TrustedKeep® is a trademark of Two Six Labs Holdings, Inc.

The TrustedKeep® platform and its components are licensed under the TrustedKeep® End User License Agreement (EULA), available online at <https://twosixtech.com/products/trustedkeep/EULA>.

## Introduction

This guide is intended for administrators responsible for installing, configuring and maintaining TKFS, the TrustedKeep encrypted filesystem, on Linux hosts. It also covers the TKFS settings a TrustedGateway administrator makes. TKFS administrators need to be familiar with:

- Linux System Administration: packages, systemd services, mounts and file permissions.

- Public Key Infrastructure (PKI): client certificates, private keys and the role of Certificate Authorities (CAs).

- Transport Layer Security (TLS): mutual authentication between a client and a server.

- TrustedGateway Administration: the TrustedGateway configuration and admin UI, covered in the **TrustedGateway Administrator Guide**.

- Amazon EC2: instance metadata and instance identity documents, if you plan to use instance binding.

Unless stated otherwise, all commands in this guide are run as the root user.

## Overview

TKFS encrypts data at the file level. Applications read and write plaintext through a mountpoint, and TKFS stores every file encrypted in a separate directory, the cipherdir. File contents are encrypted with AES-256-GCM, and file names, symbolic link targets and extended attributes are encrypted as well. POSIX ACLs, file sizes, owners, permissions, timestamps and the directory layout are not encrypted. TKFS is a user-mode filesystem built on FUSE.

The keys that encrypt a filesystem are never stored in plaintext. TrustedKMS holds a key encryption key (KEK) for each filesystem, and the cipherdir holds only data keys wrapped under that KEK. When a filesystem mounts, TKFS asks TrustedGateway to unwrap its data keys, and keeps them in memory that is locked so it is never swapped to disk.

Each TKFS host authenticates to TrustedGateway with its own client certificate. A TrustedGateway administrator decides which certificates may connect, can block a certificate or a filesystem, and can ask a filesystem to move to a new data key. Every mounted filesystem sends TrustedGateway a heartbeat every 5 minutes. When TrustedGateway refuses it, or cannot be reached for about 15 minutes, the filesystem is suspended: it stays mounted, but its file operations fail until TrustedGateway accepts it again.

## Definitions

### Cipherdir

The directory that holds a filesystem's encrypted files, its configuration file gocryptfs.conf and its key ring. The default is /var/lib/tkfsv2/data.

### Mountpoint

The directory where TKFS presents the plaintext of a mounted filesystem. The default is /mnt/tkfsv2.

### Key Ring

The KR directory in the cipherdir. It holds every data key the filesystem has used, each wrapped under the filesystem's KEK. Keys are added but never removed, so data written under an older key stays readable.

### KEK ID

The identity of a filesystem at TrustedGateway and TrustedKMS. TrustedKMS creates the filesystem's KEK the first time it mounts, and every host that mounts the filesystem uses the same KEK ID.

### Node ID

An identifier for a mount, recorded in gocryptfs.conf when the filesystem is created. It is a random UUID unless one is given.

### Distinguished Name (DN)

The subject distinguished name of a host's client certificate. TrustedGateway takes it from the certificate the host presents, and allows or refuses it on the TKFS **Access Control** tab.

### Instance

One DN, node ID and, on EC2, machine that a filesystem mounts with. TrustedGateway lists instances on the TKFS **Instances** tab. A filesystem mounted on another EC2 instance, or with another certificate or node ID, is a second instance of the same filesystem.

### Suspension

The state of a mounted filesystem that TrustedGateway has refused, that has lost contact with it, whose key ring another host has changed, or whose cipherdir storage has stopped answering. A suspended filesystem stays mounted, but its file operations fail with "Permission denied". It resumes by itself once TrustedGateway accepts it again and its storage answers, except after a key-ring change, which needs a remount.

### Instance Binding

An optional TrustedGateway setting that ties each filesystem to the EC2 instance it first mounts on, so that a copy of its cipherdir cannot be mounted on another machine.

## Installation Preparation

### System Requirements

TKFS requires Linux (x86-64 or ARM64) with systemd and FUSE. It is delivered as an rpm for Red Hat Enterprise Linux and compatible distributions, from version 7, and as a deb for Debian. The package manager installs FUSE with it.

TKFS locks all of its memory so that keys are never written to swap. Size the host's memory for the mounts it runs.

TKFS v2 requires TrustedGateway and TrustedKMS 2.16.0 or later.

### Firewall Settings

A TKFS host makes outbound connections only, except for an optional health check.

| Port | Direction | TLS | Mutual Auth | Description
|------|----------------|----|-----------|-------------------|
| 7083 | Outbound to TrustedGateway | Y | Y | TKFS key requests and heartbeats |
| 80 | Outbound to 169.254.169.254 | N | N | EC2 instance metadata, read on EC2 for instance binding |
| 8002 | Inbound | N | N | TKFS health check |

TrustedGateway must accept connections on port 7083 from the TKFS hosts. On AWS, add an inbound rule for TCP port 7083 from the TKFS hosts to the gateways' security group. If TrustedGateway is behind a load balancer, the load balancer must forward TCP port 7083 to the gateways without terminating TLS.

The health check answers on all interfaces without authentication. If a monitoring system on another host probes it, open the port to that system only. On AWS, add an inbound rule for TCP port 8002 from the monitoring system to the TKFS host's security group. With firewalld:

```
firewall-cmd --zone=public --permanent --add-rich-rule='rule family="ipv4" source address="<monitor ip>" port port="8002" protocol="tcp" accept'
firewall-cmd --reload
```

### Host Certificates

Each TKFS host needs a client certificate and private key from your own PKI. TKFS does not create or request certificates.

> *Certificate requirements*
>
> - Issued by a CA that you will add to TrustedGateway as a TKFS trusted CA, or by a CA that chains to one
> - Not a CA certificate
> - Not expired
> - Have a private key that is not protected by a passphrase. An ML-DSA private key must hold only its seed: convert one that OpenSSL made with `openssl pkey -in <key file> -provparam ml-dsa.output_formats=seed-only -out client.key.pem`
> - Have TLS Web Client Authentication Extended Key Usage, or no Extended Key Usage at all
> - No commas or semicolons inside the subject's attribute values
> - Every CA certificate in its chain must meet the same Extended Key Usage requirement

TKFS recommends the following:

- Use an ML-DSA, ECDSA (P-384 or P-521) or RSA (3072 bits or larger) key for host certificates and the CAs that issue them.
- Give each host its own certificate, so that it can be refused on its own.
- Add to TrustedGateway only the CA that issues your TKFS host certificates, not its chain or a root that also issues certificates for other uses. Every CA certificate added to TrustedGateway is trusted.

### The Gateway CA

TKFS verifies TrustedGateway's server certificate against the CA that signed it, the gateway CA. Download it in one of these ways:

- In the TrustedGateway admin UI, click **Show gateway CA** in the **Gateway Configuration** panel of the **Dashboard**, then click **Download gateway-ca.cert.pem**.
- In the TrustedKMS UI, open **Configuration > Certificates** and click **Download CA** under **Intermediate Certificate Authority**. The browser saves the file as cacert.pem. Rename it gateway-ca.cert.pem.
- From the TrustedGateway admin API, with a TrustedGateway administrator certificate: GET /api/v1/management/gatewayca answers with the gateway CA in PEM format. Save it as gateway-ca.cert.pem.

If the gateway CA changes, mounts can no longer verify TrustedGateway and are suspended within about 15 minutes. Download the new gateway CA, add it to gateway-ca.cert.pem on every host, and restart each mount. The file may hold several CA certificates, so the old and new CAs can be kept together.

### TrustedGateway Settings

The TrustedGateway configuration, which each TrustedGateway reads from its EC2 user data at startup (see the **TrustedGateway Administrator Guide**), has two TKFS parameters:

- TKFSDataKeyPort - port of the TKFS data-key listener - defaults to 7083
- TKFSRequireBinding - true to require instance binding (see Instance Binding) - defaults to false

Set them the same on every TrustedGateway in the tenant.

The data-key listener starts only once a trusted CA has been added on the TKFS page, so the port refuses connections until then.

TrustedGateway's server certificate must name the gateway host given at *-init*. The certificate names:

- The gateway's IP addresses
- Its AWS public and private DNS names
- The DNS name of the load balancer it is registered with when it starts
- Every name in *AltNames*

To reach TrustedGateway by another DNS name, such as your own DNS record for it, add the name to *AltNames* in the TrustedGateway configuration. For a TrustedGateway cluster, use the load balancer's DNS name.

Every mount uses the gateway host given at *-init*, so give one that does not change. An EC2 public IP address, and the public DNS name built from it, changes when the instance stops and starts, unless it is an Elastic IP address.

## Configuring TrustedGateway for TKFS

TKFS is managed on the TKFS page of the TrustedGateway admin UI. Click **TKFS** in the menu. The page has the tabs **Instances**, **Access Control**, **Trusted CAs** and **Instance Binding**. It requires a TrustedGateway administrator certificate. The settings are stored in TrustedKMS and apply to every TrustedGateway in the tenant, and each change is recorded in the TrustedKMS audit log.

The same operations are available through the TrustedGateway admin API, described in the TKFS Data-Key Service section of the **TrustedGateway Administrator Guide**.

Before the first host can mount a filesystem:

1. Add the CA that issues the hosts' client certificates on the **Trusted CAs** tab.
2. Allow each host's DN on the **Access Control** tab.

### Trusted CAs

A TKFS host can connect only with a client certificate that chains to one of the trusted CAs. To add a CA:

1. Click **Add New CA**.
2. Paste a PEM certificate, or click **Load from file**.
3. Check the certificates previewed below, and click **Add**.

![Add Trusted CA](./images/tkfs-add-ca.png){width=90%}

Every certificate added must be a CA certificate. TrustedGateway applies an added CA within 40 seconds.

The table lists each CA's Subject, Issuer, Expires date and SHA-256 Fingerprint.

![Trusted CAs](./images/tkfs-trusted-cas.png){width=90%}

To remove a CA, click its delete icon. Hosts whose certificates chain only to that CA can no longer connect. Their mounted filesystems are suspended within about 15 minutes.

**Removing the last trusted CA stops the data-key listener, and every mounted TKFS filesystem in the tenant is suspended within about 15 minutes.**

### Access Control

A TKFS host may connect when its client certificate chains to a trusted CA, its DN is allowed, and no blocklist entry matches it. **With no DN allowed, no TKFS filesystem can mount.**

![Access Control](./images/tkfs-access-control.png){width=90%}

**Allowed DNs**

To allow a DN, click **Add New DN**, enter it in the **Client certificate DN** field, and click **Allow**.

![Allow DN](./images/tkfs-add-dn.png){width=90%}

To remove a DN, click its delete icon. Filesystems mounted with that DN are suspended at their next heartbeat, within 5 minutes, until it is allowed again.

**Blocklist**

A blocklist entry refuses every instance that matches all of the fields it fills in. To add one, click **Add New Block**, fill in at least one of **DN**, **Node ID** and **KEK ID**, optionally a **Reason**, and click **Block**. **Block** in a row's menu on the **Instances** tab opens the same dialog with the KEK ID filled in.

![Block TKFS Instances](./images/tkfs-add-block.png){width=90%}

| To refuse | Fill in |
|----------------------|-------------|
| Every filesystem a certificate mounts | DN |
| One filesystem, on every host | KEK ID |
| One node ID of a filesystem | KEK ID and Node ID |

To cut off a host, block its DN. Blocking a node ID or KEK ID is not enough: the host reports both itself, and a new filesystem gets new ones.

A blocked filesystem is suspended at its next heartbeat, within 5 minutes. To unblock it, click the entry's delete icon. An entry is removed only as a whole: removing a DN entry leaves any entry that names the same DN and a node ID.

### Instances

The **Instances** tab of the TKFS page lists every instance that has mounted, grouped by KEK ID, and refreshes every 30 seconds. A filesystem with more than one instance has a summary row that expands to show each instance. The search box matches the KEK ID and the text in the other columns.

![Instances](./images/tkfs-instances.png){width=90%}

- KEK ID - The filesystem
- DN - The DN of the host's certificate
- Node ID - The node ID of the mount
- Key Index - The key-ring index the instance encrypts new data with
- Key Created - When TrustedKMS created that key
- Last Mounted - When the instance last mounted or resumed from suspension
- Host - The EC2 instance ID and region the instance runs on
- Binding - Whether the filesystem is bound, shown when the gateway requires binding
- Status - The instance's status, below

| Status | Description |
|-----------|---------------------------------------------------|
| Active | The instance last reported that it is mounted. A mount that crashed or lost contact with TrustedGateway may still show as Active |
| Unmounted | The instance reported an unmount |
| Blocked | A blocklist entry matches the instance, so its file operations fail until it is unblocked |
| Refused | TrustedGateway requires binding and the instance cannot pass the binding check. Hover over the status for the reason |
| No record | A binding exists for a filesystem that has no instance record |

The tab warns when instances are unmounted, and when a filesystem is reported mounted by more than one instance without all of them using *-sharedstorage*.

An instance's row has a menu with these actions:

- Rekey - Moves the instance to a new data key (see Key Rotation and Rekeying)
- Block - Adds a blocklist entry with the KEK ID filled in
- Forget - Removes the instance's record, any rekey still pending for it, and its filesystem's binding. It does not delete the filesystem's KEK. A mounted instance registers again at its next heartbeat; to stop it, block it instead

A filesystem's summary row has **Block** and, when the filesystem is bound, **Unbind**, which removes its binding (see Instance Binding).

**Forget on any instance also unbinds its filesystem.** When TrustedGateway requires binding, every running mount of the filesystem is then suspended at its next heartbeat until it is remounted, and the next machine to mount it is bound to it. Do not forget a Refused instance from another machine: block its DN instead.

## Installation

TKFS is installed with a single package, trustedkeep-tkfsv2-&lt;version&gt;-&lt;release&gt;.&lt;arch&gt;.rpm or trustedkeep-tkfsv2_&lt;version&gt;-&lt;release&gt;_&lt;arch&gt;.deb. Download it to the host by your preferred means.

```
dnf install ./trustedkeep-tkfsv2-<version>-<release>.<arch>.rpm
```

On version 7 distributions, such as Red Hat Enterprise Linux 7 and CentOS 7, use yum instead of dnf. On Debian:

```
apt install ./trustedkeep-tkfsv2_<version>-<release>_<arch>.deb
```

The package installs:

| Path | Description |
|------------------------------|---------------------------|
| /opt/tkfsv2/bin/tkfsv2 | The TKFS program |
| /etc/tkfsv2/tkfsv2.conf | Settings for the mount, kept on upgrade |
| /etc/tkfsv2/certs/ | The host's certificates (mode 0700) |
| /var/lib/tkfsv2/ | The directory for the default cipherdir |
| /usr/lib/systemd/system/tkfsv2.service | The mount's systemd service |
| /opt/tkfsv2/sbom/ | The software bill of materials |
| /opt/tkfsv2/doc/LICENSES | The gocryptfs license |

### Installing the Certificates

Copy three files into /etc/tkfsv2/certs, with exactly these names:

| File | Contents |
|---------------|------------------------------------------|
| client.cert.pem | The host's client certificate in PEM format, followed by any intermediate CAs between it and the trusted CA |
| client.key.pem | The certificate's private key in PEM format, not protected by a passphrase |
| gateway-ca.cert.pem | The gateway's CA. Note that this is likely NOT the CA that signed the above certificates |

TKFS reads these files when a mount starts. After replacing them, restart the mount.

### Upgrading TKFS

Install the new package over the old one, then restart the service:

```
rpm -Uvh trustedkeep-tkfsv2-<version>-<release>.<arch>.rpm
systemctl restart tkfsv2
```

On Debian, install the new package with `apt install ./trustedkeep-tkfsv2_<version>-<release>_<arch>.deb`.

The upgrade does not restart a running mount: the old version keeps running until the service restarts. A restart unmounts the filesystem, so stop the applications that use it first.

The upgrade keeps an edited tkfsv2.conf. If the new package also changes the default, rpm saves the new default beside it as tkfsv2.conf.rpmnew. On Debian, apt asks what to do with the edited file instead: the default answer, N, keeps it and saves the new default as tkfsv2.conf.dpkg-dist. To upgrade without the question, add `-o Dpkg::Options::=--force-confold` to the apt command. The upgrade replaces /usr/lib/systemd/system/tkfsv2.service, so make local changes to the service with `systemctl edit tkfsv2`. Service files copied for a second filesystem are not upgraded.

### Removing TKFS

Stop and disable the service, and the service of any additional TKFS filesystems, before removing the package:

```
systemctl disable --now tkfsv2
rpm -e trustedkeep-tkfsv2
```

On Debian, remove it with `apt remove trustedkeep-tkfsv2`.

Removing the package leaves the cipherdir and the mountpoint, the certificates and any extra settings files in /etc/tkfsv2, and service files copied to /etc/systemd/system. On rpm systems, an edited tkfsv2.conf is saved as tkfsv2.conf.rpmsave. On Debian, `apt remove` keeps tkfsv2.conf and `apt purge` deletes it. **Deleting a cipherdir destroys its data.** If the mountpoint was made immutable, clear the attribute with `chattr -i <mountpoint>` before removing it. On TrustedGateway, block or forget the host's instances.

## Creating a Filesystem

> *Prerequisites*
>
> - The TKFS package must already be installed
> - The host's certificates must be in /etc/tkfsv2/certs
> - The CA that issued the host's certificate must be a trusted CA, and the host's DN allowed, on TrustedGateway's TKFS page

First, create the cipherdir and the mountpoint:

```
mkdir -p <cipherdir> <mountpoint>
```

For example, `mkdir -p /var/lib/tkfsv2/data /mnt/tkfsv2` creates the paths tkfsv2.conf uses by default.

TKFS does not require the following, but they are recommended:

- `chmod 700 <cipherdir>`, so that other users cannot see the sizes, timestamps and layout of the encrypted files.
- `chattr +i <mountpoint>`, so that files cannot be written unencrypted to the mountpoint while it is not mounted.

The cipherdir must be empty. If applications will set extended attributes on their files, the cipherdir must be on a filesystem that supports user extended attributes.

Next, create the filesystem, naming the TrustedGateway host and data-key port:

```
/opt/tkfsv2/bin/tkfsv2 -init -gateway-host <gateway host>:<data-key port> <cipherdir>
```

For example, `-gateway-host gateway.example.com:7083`.

TKFS writes gocryptfs.conf into the cipherdir, recording the gateway host and a node ID. TKFS does not connect to the gateway host until the first mount, so a wrong host is not reported here. Mounts always connect to the recorded gateway host and ignore *-gateway-host*. To change it, edit *GatewayHost* in gocryptfs.conf.

The service reads the cipherdir, the mountpoint and the mount options from /etc/tkfsv2/tkfsv2.conf. Edit it if you used other paths:

```
================ tkfsv2.conf ================

CIPHERDIR=/var/lib/tkfsv2/data
MOUNTPOINT=/mnt/tkfsv2
TKFS_OPTS="-gateway-cert-dir /etc/tkfsv2/certs"

=============================================
```

Finally, enable and start the service:

```
systemctl enable --now tkfsv2
```

The command returns once the filesystem is mounted, or reports that the start failed. On this first mount, TrustedKMS creates the filesystem's KEK and TKFS writes the first data key to the key ring. The first mount must be read-write. Check the result:

```
systemctl status tkfsv2
journalctl -u tkfsv2
```

A successful start logs:

```
<time> Process locked to memory
Connecting to TrustedGateway: <gateway host>:<data-key port>
Loaded gateway mTLS certificate from /etc/tkfsv2/certs
Serving health checks on [::]:8002
Filesystem mounted and ready.
Notifying systemd that TKFS is ready.
```

A host that is not on EC2, or cannot reach the instance metadata service, also logs that it found no instance-identity document. The warning is harmless unless TrustedGateway requires instance binding.

The filesystem appears on TrustedGateway's **Instances** tab within 30 seconds. To find its KEK ID on the host:

```
grep KeyID <cipherdir>/KR/00000
```

## Managing a Mount

### Starting and Stopping

The tkfsv2 service mounts the filesystem when it starts and unmounts it when it stops:

```
systemctl start tkfsv2
systemctl stop tkfsv2
systemctl restart tkfsv2
```

Stopping the service, or unmounting the filesystem with umount, reports the unmount to TrustedGateway. Unmounting with umount leaves the service stopped.

TKFS logs to the journal (`journalctl -u tkfsv2`). Add *-q* to *TKFS_OPTS* to leave out informational messages, including failed heartbeats and the message that a suspended filesystem has resumed. Warnings and errors are always logged.

### Automatic Restarts

The service restarts a failed mount every 30 seconds, with no limit. It does not restart after exit codes 33, 35 and 38. Fix the cause, then start the service again. See Troubleshooting for the exit codes.

Some other failures also need an administrator, such as a TKFS v1 cipherdir (exit code 27), a gateway CA or gateway host that does not match TrustedGateway's certificate (exit code 36), or a node ID already in use (exit code 37). The service retries those every 30 seconds until they are fixed.

### Health Check

While a filesystem is mounted, TKFS answers HTTP requests on its health check port, 8002 by default, with an empty body, for any path: 200 OK, or 503 Service Unavailable while the filesystem is suspended. The port accepts connections before the mount is ready but answers only once it is, so probe it with HTTP rather than a TCP connect.

To use another port, add *-health-check-port=&lt;port&gt;* to *TKFS_OPTS*. To turn the health check off, add *-health-check-port=-1*.

### Access for Other Users

By default, only root can use the mountpoint. To let other users in, add *-allow_other* to *TKFS_OPTS* and let them open the cipherdir, for example with `chmod 755 <cipherdir>`. Normal file permissions then apply, and files are owned by the user who creates them.

### A Second Filesystem on One Host

A second filesystem needs its own settings file, cipherdir, mountpoint, health check port and service. Copy the settings file under a name of your choice:

```
cp /etc/tkfsv2/tkfsv2.conf /etc/tkfsv2/<name>.conf
```

In the copy, set *CIPHERDIR* and *MOUNTPOINT* to the new cipherdir and mountpoint, and add *-health-check-port=&lt;port&gt;* with an unused port to *TKFS_OPTS*. For example, for the name second: /var/lib/tkfsv2/data2, /mnt/tkfsv2-second and port 8003. Then create the filesystem and its service:

```
mkdir -p <cipherdir> <mountpoint>
chmod 700 <cipherdir>
chattr +i <mountpoint>
/opt/tkfsv2/bin/tkfsv2 -init -gateway-host <gateway host>:<data-key port> <cipherdir>
sed 's|/etc/tkfsv2/tkfsv2.conf|/etc/tkfsv2/<name>.conf|' /usr/lib/systemd/system/tkfsv2.service > /etc/systemd/system/tkfsv2-<name>.service
systemctl daemon-reload
systemctl enable --now tkfsv2-<name>
```

Both filesystems can use the same certificates. Package upgrades do not update the copied service file.

## Key Rotation and Rekeying

TKFS moves a filesystem to a new data key automatically after 2^30^ (1,073,741,824) encryption operations under one key, about 4 TB of data written. *-rotate-op-threshold* lowers that number. The count is checked before mounting and at each heartbeat, every 5 minutes. Automatic rotation cannot be turned off.

A TrustedGateway administrator can also rekey an instance: click **Rekey** in the instance's menu on the **Instances** tab and confirm. The instance moves to a new data key at its next heartbeat, within 5 minutes. If it is not mounted, it moves the next time it mounts read-write with the same DN, node ID and machine. A read-only mount leaves the rekey pending. The rekey is complete when the instance's **Key Index** changes and its **Key Created** time is later than the request. With *-sharedstorage*, the other mounts of the filesystem move to the new key as well.

![Rekey an Instance](./images/tkfs-rekey.png){width=90%}

**Rotation and rekeying do not re-encrypt existing data.** New writes use the new key, and data written earlier stays under the key that wrote it, readable for as long as the key ring and the filesystem's KEK exist. To re-encrypt existing data under a new KEK, copy it into a new TKFS filesystem.

Frequent rekeying lengthens the time a mount takes to start.

## Suspension and Revoking Access

### Suspension

A suspended filesystem stays mounted, but almost every file operation on it fails with "Permission denied", including listing the mountpoint. Files that are already open can still be closed. The health check answers 503 Service Unavailable. TKFS logs:

```
File operations on <mountpoint> now fail (permission denied) until the key service vouches for this mount again.
```

The filesystem resumes by itself, without a remount, at the first heartbeat after the cause is fixed, and TKFS logs, unless *-q* is set:

```
File operations on <mountpoint> resume.
```

| Cause | When file operations stop | How it resumes |
|-----------------------|--------------------|--------------------|
| The DN is removed from **Access Control** | At the next heartbeat, within 5 minutes | The DN is allowed again |
| A blocklist entry matches | At the next heartbeat, within 5 minutes | The entry is removed |
| TrustedGateway or TrustedKMS cannot be reached | After 3 failed heartbeats, about 15 minutes | TrustedGateway answers again |
| The host's CA is removed from **Trusted CAs** | After 3 failed heartbeats, about 15 minutes | The CA is added again |
| The host's certificate expires | After 3 failed heartbeats, about 15 minutes | A valid certificate is installed and the mount restarted |
| TrustedGateway requires binding and the instance fails the binding check | At the next heartbeat, within 5 minutes | The filesystem is remounted on the bound machine, or its binding is removed and it is remounted |
| The storage under the cipherdir stops answering, such as a hung NFS server | After 3 heartbeats, about 15 minutes | The storage answers again |
| Another host adds a key to the key ring of a filesystem mounted without *-sharedstorage* | Within about 10 seconds | The filesystem is remounted |

A suspended filesystem keeps its keys in memory. **To remove a filesystem's keys from a host's memory, stop its mount.**

All but the last cause also refuse a mount that is starting. A refusal, including a removed CA or an expired certificate, ends the start with exit code 33, and an unreachable TrustedGateway with exit code 36.

### Revoking a Host

To cut off a host, remove its DN from **Access Control** or add a blocklist entry for its DN. It cannot mount again, and its mounted filesystems are suspended at their next heartbeat, within 5 minutes. Until then, a mounted filesystem keeps serving from the keys in its memory: to stop it at once, also stop the mount on the host. Removing an issuing CA from **Trusted CAs** refuses every certificate that chains only to it, and mounted filesystems are suspended within about 15 minutes.

TrustedGateway checks certificate revocation only when OCSP or CRL checking is turned on in its configuration (see the **TrustedGateway Administrator Guide**). Without it, a copied private key works for as long as its DN is allowed: keep a revoked host's DN blocked, and give its replacement certificate a new DN.

## Instance Binding

Instance binding ties each filesystem to the EC2 instance where it first mounts, identified by its AWS account, region and instance ID. A host proves its instance with the identity document that AWS signs, which TKFS reads from the EC2 instance metadata service. Once a filesystem is bound, TrustedGateway refuses it on any other machine, and refuses any host that cannot prove its machine.

**Only a TrustedGateway whose configuration sets *TKFSRequireBinding* checks bindings.** One without it serves a bound filesystem on any machine. Set *TKFSRequireBinding* on every TrustedGateway in the tenant, including any added later. The **Instance Binding** tab shows whether the TrustedGateway serving the page requires binding.

![Instance Binding](./images/tkfs-instance-binding.png){width=90%}

To turn on binding:

1. On the **Instance Binding** tab, click **Add New Certificate** and add the AWS RSA-2048 identity certificate for each region your TKFS hosts run in. AWS publishes them in its EC2 documentation under "AWS public certificates for instance identity document signatures". The DSA and other RSA certificates listed there will not verify.
2. Set *TKFSRequireBinding* to true in the configuration of every TrustedGateway in the tenant, and restart each TrustedGateway.
3. Restart the tkfsv2 service on each TKFS host, then check the **Host** column of the **Instances** tab: each filesystem is bound to the first machine that mounts it.

Add the identity certificates first. A TrustedGateway that requires binding but has none cannot check any host, so new mounts fail and mounted filesystems are suspended within about 15 minutes.

Filesystems mounted before step 2 are suspended at their first heartbeat to a TrustedGateway restarted in step 2. They stay suspended until step 3 remounts them.

To move a bound filesystem to another machine, **Forget** its instance on the **Instances** tab or, if it has several instances, click **Unbind** in its summary row's menu. The filesystem is then bound to the next machine that mounts it. A mount still running when its binding is removed is suspended at its next heartbeat, until it is remounted.

![Unbind a Filesystem](./images/tkfs-unbind.png){width=90%}

Hosts that run TKFS in a container need the instance metadata service reachable from the container: IMDSv1, or IMDSv2 with a hop limit of at least 2. A host that cannot read its identity document logs:

```
No instance-identity document (<reason>); a gateway that requires instance binding will refuse this mount
```

Behind a TrustedGateway that requires binding, such a mount is refused with exit code 33 and is not restarted. Start it again once the instance metadata service answers.

Instance binding cannot be used with *-sharedstorage*: a TrustedGateway that requires binding refuses every *-sharedstorage* mount (exit code 35).

## Shared Storage

With *-sharedstorage*, several mounts can use one cipherdir at the same time: on several hosts that share its storage, or more than once on one host.

> *Requirements*
>
> - Every mount of the cipherdir must use *-sharedstorage*
> - Each mount needs its own node ID: give every mount after the first its own *-node-id*
> - Mounts on one host each need their own health check port
> - The cipherdir's filesystem must support hard links, and must refuse to create a link under a name another host has already created
> - To use extended attributes, the filesystem must also support byte-range locks across hosts and show every host the same inode numbers
> - TrustedGateway must not require instance binding

TKFS checks for hard links when it mounts, but cannot check the rest. AWS EFS meets the link requirement and has no extended attributes.

Do not run *-init* on the other hosts. On each, install TKFS and the host's certificates, create the mountpoint, set *CIPHERDIR* to the shared cipherdir, and give the mount its own node ID. For example, on a second host:

```
TKFS_OPTS="-gateway-cert-dir /etc/tkfsv2/certs -sharedstorage -node-id host-b"
```

Rotation and rekeying are shared: when one mount moves to a new key, the others adopt it within about 10 seconds. *-sharedstorage* turns off some caching, so file access is slower.

**TKFS does not coordinate writes to the same file from different mounts. Do not write to one file from more than one mount at a time.**

> *Notes*
>
> - *-fsck* notices a mount only on its own host. Stop the filesystem's mounts on every host before running it.
> - On NFS, a host can still find a file under a name another host renamed or deleted for up to a minute, until its NFS client's cache expires. Directory listings are current.
> - If a host crashes or loses its network, its node ID can stay in use for up to about 90 seconds, until the NFS server's lease on it expires. A mount that uses that node ID on another host fails with exit code 37 until then, and the service retries it. If the host comes back after another mount has taken its node ID, both mounts keep running with it: stop one of them.

Without *-sharedstorage*, a second mount of a cipherdir on the same host is refused (exit code 32), and a mount whose key ring gains a key from another host is suspended until it is remounted.

## Backup and Recovery

### Backing Up a Filesystem

Back up the whole cipherdir, including gocryptfs.conf, the KR directory, the files' extended attributes and their POSIX ACLs. Back it up with the mount stopped, or from a snapshot of its volume. To back up a stopped mount:

```
systemctl stop tkfsv2
tar --xattrs --acls -czf <backup file> -C <cipherdir> .
systemctl start tkfsv2
```

### Restoring a Filesystem

Stop the service, restore the cipherdir into an empty directory with its extended attributes and ACLs, and start the service again:

```
systemctl stop tkfsv2
mkdir -p <cipherdir>
tar --xattrs --acls -xzf <backup file> -C <cipherdir>
systemctl start tkfsv2
```

**Do not restore into a cipherdir while its service is running.** The service can mount the partly restored filesystem, and data written to it can be lost.

A restored filesystem keeps its KEK, so blocks by KEK ID and its binding still apply. On another host it appears as a new instance: **Forget** the old one before starting the service, which also removes the binding. To use a different gateway host, edit *GatewayHost* in gocryptfs.conf.

To check the restored copy, run `/opt/tkfsv2/bin/tkfsv2 -fsck -gateway-cert-dir /etc/tkfsv2/certs <cipherdir>` before starting the service. It decrypts every file and reports "fsck summary: no problems found" or the number of corrupt files.

> **Note.** Behind a TrustedGateway that requires binding, *-fsck* binds an unbound filesystem to the machine that runs it, and is refused with exit code 33 on any other machine. Run it on the host that will mount the filesystem.

### Replacing a Host Certificate

Nothing ties a filesystem to one certificate. Replace client.cert.pem and client.key.pem with any certificate from a trusted CA whose DN is allowed. If the DN has changed, use **Forget** on the old instance. Then restart the mount.

Replace a certificate before it expires, or its mounts are suspended.

## Migrating from TKFS v1

TKFS v2 no longer needs TrustedBoundary: each host connects to TrustedGateway, where an administrator chooses which hosts may connect and can block a host or a filesystem. It is also faster: in a PostgreSQL benchmark on the same host, TKFS v2 processed about 40% more transactions per second than v1.

TKFS v2 cannot read a v1 cipherdir, so migrate by copying the data from the v1 mountpoint to the v2 one. TKFS v1 runs as the tkfs service and mounts /cipher on /data, with its health check on port 8000 by default. TKFS v2 uses different files, services, directories and ports, so both run on the same host during the migration. The v2 cipherdir needs room for a full copy of the data, plus about 1%.

To migrate a host:

1. Install TKFS v2 and create a v2 filesystem as described in this guide.
2. Stop the applications that write to /data.
3. Copy the data as root, preserving ownership, permissions and extended attributes:

    ```
    cp -a /data/. <mountpoint>/
    ```

    This also gives the cipherdir the permissions of /data. If you restricted the cipherdir to root, run `chmod 700 <cipherdir>` again afterwards.

4. Compare the copy with the original:

    ```
    diff -r /data <mountpoint>
    ```

5. Stop and disable TKFS v1, then point the applications at the v2 mountpoint. To keep the old path instead, set MOUNTPOINT in tkfsv2.conf to /data once v1 has unmounted it and the directory is empty, and restart tkfsv2. As recommended in Creating a Filesystem, make it immutable with `chattr +i /data`.

POSIX ACLs are copied, but TKFS v2 enforces them only when *-acl* is in TKFS_OPTS.

## Troubleshooting

### Exit Codes

A mount that fails to start exits with one of these codes. A running mount does not exit when TrustedGateway refuses it or cannot be reached: the filesystem is suspended instead.

| Code | Meaning | Restarted |
|-----|-----------------------------------------------------|---------|
| 0 | Unmounted normally | No |
| 1 | Invalid option, missing *-gateway-cert-dir*, read-only first mount, or memory lock failed | Yes |
| 2 | TKFS crashed; the journal shows the panic | Yes |
| 6 | The cipherdir is missing or not a directory, is not empty at *-init*, or holds data but no key ring | Yes |
| 7 | The first mount could not create the cipherdir's root gocryptfs.diriv | Yes |
| 8 | gocryptfs.conf or a key-ring entry is damaged, or gocryptfs.conf does not match the one the filesystem was first mounted with | Yes |
| 10 | The mountpoint is missing, not empty, or inside the cipherdir | Yes |
| 11 | A certificate file is missing or invalid, or a key-ring entry is missing | Yes |
| 15 | Stopped by the service (counted as success) | No |
| 19 | The kernel refused the FUSE mount | Yes |
| 23 | gocryptfs.conf, the key-ring directory or a key-ring entry cannot be read: the cipherdir was never initialized, or a permission or I/O error | Yes |
| 24 | The key ring cannot be written, for example because the cipherdir is read-only or full | Yes |
| 26 | *-fsck* found corrupt files | — |
| 27 | The cipherdir is a TKFS v1 filesystem | Yes |
| 30 | /dev/null cannot be opened | Yes |
| 31 | The health check port is in use | Yes |
| 32 | The filesystem is already mounted on this host | Yes |
| 33 | TrustedGateway refused the instance or its certificate | No |
| 34 | A rotation required before mounting failed | Yes |
| 35 | The gateway requires binding, which a *-sharedstorage* mount cannot use | No |
| 36 | TrustedGateway could not be reached, or its certificate could not be verified | Yes |
| 37 | Another mount of the filesystem uses the same node ID | Yes |
| 38 | The filesystem uses XChaCha20-Poly1305, which FIPS mode refuses | No |

### Common Problems

| Symptom | Cause | What to do |
|--------------------|------------------|--------------------|
| Every file operation fails with "Permission denied", but the filesystem is still mounted | The filesystem is suspended | Check the journal, the **Instances** tab, Access Control, the network path to TrustedGateway and the storage under the cipherdir |
| Start fails with "x509: certificate signed by unknown authority" | gateway-ca.cert.pem does not hold the gateway CA | Download the gateway CA again |
| Start fails with "x509: certificate is valid for ..., not &lt;gateway host&gt;" | The gateway host is not named in TrustedGateway's certificate | Add the name to the gateway's *AltNames* |
| Start fails with "connection refused" on port 7083 | No trusted CA has been added yet, or a firewall blocks the port | Add a trusted CA; open port 7083 |
| Start fails with "the gateway refused this instance" (exit code 33) | The DN is not allowed, the instance is blocked, or it failed the binding check | Check **Access Control** and the **Instances** tab, then start the service |
| Start fails with exit code 37 | Two mounts use one node ID, or the host that last used it crashed less than about 90 seconds ago | Give the second mount its own *-node-id* |
| "WARN: MEMLOCK is not unlimited" | The memory lock limit is too low outside the service | Run TKFS through the tkfsv2 service, or raise the memlock limit |
| An instance shows as Active after its host was lost | The host could not report the unmount | Use **Forget** on the instance |

## Command-Line Reference

The service passes TKFS_OPTS to every mount. A negative value must be joined with "=", for example *-health-check-port=-1*.

| Option | Default | Description |
|--------------------------|------------------|----------------------------------------|
| -init |  | Create a filesystem in an empty cipherdir |
| -gateway-host &lt;host:port&gt; | &lt;this host's private IP address&gt;:7083 | TrustedGateway host and data-key port, recorded at *-init*. Always give it |
| -node-id &lt;id&gt; | A random UUID at *-init*; at mount, the recorded node ID | At *-init*, the node ID to record. At mount, a node ID for this mount only |
| -gateway-cert-dir &lt;dir&gt; | None | Directory holding client.cert.pem, client.key.pem and gateway-ca.cert.pem. Required to mount and for *-fsck* |
| -sharedstorage |  | Allow several mounts of one cipherdir (see Shared Storage) |
| -health-check-port &lt;port&gt; | 8002 | Health check port; a negative value turns it off |
| -rotate-op-threshold &lt;n&gt; | 1073741824 (2^30) | Encryption operations under one key before rotating, up to the default |
| -allow_other |  | Let users other than root use the mount |
| -acl |  | Enforce POSIX ACLs |
| -ro |  | Mount read-only |
| -fsck |  | Check every file of an unmounted filesystem |
| -fg |  | Stay in the foreground |
| -q |  | Leave informational messages out of the log |
| -hh |  | List every option |
| -version |  | Print the version |

*-mock-kms* and *-mock-aws* are for development only and must never be used with real data: *-mock-kms* keeps plaintext keys on local disk. *-search* is used by TrustedSearch only.
