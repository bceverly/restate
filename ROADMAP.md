<!--
Copyright (c) 2026 Bryan C. Everly
SPDX-License-Identifier: BSD-2-Clause
-->

# Roadmap

restate is meant to turn "back up the whole disk" into "record what makes this
machine different from a fresh install, and replay it". This is the order the
pieces arrive in.

## Next — restate-proxy: repositories over HTTPS, NFS still supported

The next thing worked on (Bryan, 2026-11-05). Every machine backing up to a
file server mounts it today, so every machine reaches the storage network,
append-only rests on the share's permissions and each OS's quirks, an export
names a client address that NAT hides, and a machine off the site cannot
mount at all. `restate-proxy` is a second way in: one authenticated,
append-only HTTPS service on the storage host, the same for a machine on the
LAN and one outside it (through the firewall as plain TCP, so TLS ends on the
storage host). SysManage plans it as its Phase 25.5; nothing here needs
SysManage.

What is decided:

- **A separate, optional binary in this project,** its own package, never
  started by default; someone using restate on local storage or over NFS
  never installs it
- **NFS stays, permanently:** no NFS, SMB or local-repository code is
  removed or changed in behavior; a repository is reached either way and can
  be switched back and forth, staying where it is on disk -- only the
  transport changes
- **HTTPS only,** and restores go through it as captures do
- **One implementation of the format:** the proxy links restate's own
  repository, index and hash code. TLS from OpenSSL, never written here,
  behind a small wrapper. At first libtls on OpenBSD and the system's
  OpenSSL 3 elsewhere; since post-quantum key wrapping, the pinned OpenSSL
  3.5 that `restate` links too, built statically from source on every
  platform (third_party/openssl.pin). `restate` still reaches the proxy by
  running `curl`
- **Append-only by protocol:** no delete, rename or overwrite, and no DELETE
  method at all. Prune, repack, check, protect, seal and copy stay local
  jobs on the storage host, unchanged
- **Clients known by token, never by address,** each given one repository

The order, each a release of its own:

- [x] **`restate ingest REPO PATH...`** (2.3.0.0): checks a pack (with its
      `.idx`, `.sum` and `.seek`) or a snapshot directory against a repository
      and copies it in atomically -- checked once it is inside, so what is
      checked is what goes in, and what PATH names left as it is -- refusing
      anything invalid: a pack must match its `.sum`, and its `.idx` must
      match its content where the repository is not encrypted (where it is,
      the storage has no key, so `.sum` is all it can check); a snapshot may
      refer only to packs the repository holds, and its name must be one
      nothing has. The proxy runs this same code for every upload. Fuzzed in
      CI from the first release
- [x] **Repository I/O behind a backend interface** (2.3.0.1), with the local
      one the only backend: a refactor of `repo.c`'s file operations that
      changes nothing a repository on a local disk, NFS, SMB, exFAT or FAT
      sees -- `make test-share` and CI's share jobs hold it to that, bit for
      bit -- released on its own before any networking
- [x] **`restate-proxy`** (3.0.0.0 to 3.0.0.7), all of what follows but
  signing at capture, which is the remote backend's, below:
  - [x] **Its own build, the grants, the tokens and the server** (3.0.0.0):
    `make proxy`, the one target that links a TLS library; `--check-grants`
    and `--new-token`; `--serve`, a listener and a process per connection,
    with the request's head, its client and its token checked as the
    protocol says, and the grants read again on change or SIGHUP
  - [x] **Sessions, reading, uploads and commits**, and each connection
    confined to its client's repository once its token is checked
  - HTTP/1.1 under `/v1/<client>/` -- the client in the path must be the
    token's -- with a small fixed set of endpoints: the repository's marker;
    the list of packs with sizes and sums; each pack's `.idx`, `.sum` and
    `.seek`, and the pack itself with `Range`, since a restore reads only
    the stretch `.seek` points to; the snapshots, and the files in one;
    sessions; uploads into a session's staging; a commit, which is `ingest`
  - **Operations:** `append` lists, reads metadata (every `.idx`, which an
    incremental capture needs to store nothing twice, and the snapshots'
    indexes, to pass over what has not changed) and uploads; `read` reads
    as well what a restore needs, the packs' content
  - **Sessions and locks:** opening a session takes the repository's real
    locks in the proxy -- `lock` for a capture, `readers` for a restore, the
    `flock(2)` and open file description locks a prune on the storage host
    takes -- so a capture against a prune is still "busy" and a restore's
    packs are not pruned under it; the client renews the lease while it
    runs, and a client that dies loses it within minutes. Busy is HTTP 423,
    which the client gives as exit 5, so the existing retry applies. A
    session ends by a request of its own, not a DELETE; what a dead session
    left in staging the proxy removes itself
  - **Signing at capture:** `capture --sign-with` signs a snapshot as it is
    uploaded; `restate sign` on a snapshot already there would change it, and
    through the proxy is refused, as it is once `protect` has run
  - **The allow list:** a file per client in `/etc/restate/proxy.d/`, named
    for it (`web01.conf`), in restate's own `key = value` format as job files
    are and read the same strict way: the one repository the client may use,
    its operations, and up to two token hashes (SHA-256; never a token), so a
    token is rotated by adding the new one before removing the old; an
    optional expiry, so a short-lived read-only grant for one restore can
    come later with no protocol change; and a `label` the proxy ignores, by
    which a program that writes grants knows its own. A client is added or
    removed by writing or removing its one file, renamed into place: only
    `CLIENT.conf` is read, never a dot file. Re-read on change or SIGHUP;
    written by hand, or by the SysManage agent on a storage host it manages.
    `restate-proxy --check-grants [--json]` says of each file whether it is
    good and, if not, why -- what a client refused only ever sees as 401
  - **Tokens:** 32 random bytes, base64url, prefixed `rsp_` so a secret
    scanner knows one; compared in constant time; checked before any byte
    of a request's body is read
  - **Hardened for the internet:** runs as an unprivileged user that owns
    the repositories, never root; a parent that accepts and reads the allow
    list, and a process per connection that, once the token is checked,
    confines itself to that client's repository -- `pledge` and `unveil` on
    OpenBSD, Capsicum on FreeBSD, Landlock and seccomp on Linux -- so a fault
    in the parser still cannot reach another client's; fixed limits on the
    request line and headers (8 KiB) and on a body (the largest restate
    writes that file); the request parser fuzzed in CI from the first
    release
  - The protocol: [docs/proxy-protocol.md](docs/proxy-protocol.md), a draft
    until the first release that implements it
- [x] **The remote backend in `restate`:** a repository can be
      `https://PROXY/v1/CLIENT`, with a token file (in a job,
      `repository_token_file`, held to what `passphrase_file` is: a regular
      file, yours or root's, that nobody else can read); capture, snapshots,
      list, diff, status, plan and restore work against it as against a
      local path. HTTPS by running `curl`, as `installer fetch` does: many
      files to one process and one connection, the token given in a
      curl config file (`-K`, as a Bearer header; a netrc file would send
      it as Basic) and never on a command line, each answer's status and
      `Restate-Reason` read from the headers curl writes (`-D`), and the packs' indexes cached on the
      machine as they are now, so after the first capture only new ones are
      fetched. A library is linked only if a measured capture says the small
      calls need it. A proxy whose certificate a site's CA signed is trusted
      by `repository_ca_file`, without that CA trusted by the whole machine,
      and its key can be pinned (`repository_pin_sha256`). A session is ended
      whenever restate stops, `SIGTERM` included; busy (423) and a proxy at
      its limit of sessions (503) are exit 5; and the result JSON carries
      the proxy's fixed reason for a failure (`proxy_reason`), for a program
      to choose its message by
  - [x] **What has to change (2026-11-08):** `src/remote.c`, a second kind
    of store, behind the interface in `store.h`, picked by `rs_store_at`
    for `https://`. What else treats the repository as a path:
    - `rs_repo_ref` and jobs' own `REPO::NAME` (`jobs.c`) find the last
      `::`, which a proxy at an IPv6 address (`https://[::1]:8443/...`)
      has: a URL's `::` inside `[...]` is not the separator
    - `repository` in a job is `K_PATH`, an absolute path: a URL needs a
      kind of its own (`https://HOST[:PORT]/v1/CLIENT`, nothing more)
    - `rs_repo_open` reads the marker before it takes a lock, and through
      the proxy nothing is read outside a session: the store is given the
      kind of session (`look`, `read`, `append`) when it is made, opens it
      before the marker, and `take()` is then what the session holds.
      `RS_REPO_WRITE` is `append` there: a capture through the proxy is
      always `--append-only`, which differs only in refusing a version 1
      repository, as the proxy's `409` does
    - capture asks `rs_repo_is` and `rs_repo_dir_encrypted` of its output
      up to five times before it opens it, each a session through the
      proxy: for a URL, `rs_repo_is` is true without asking, and whether it
      is encrypted is checked once it is open
    - `rs_repo_init` and `rs_repo_protect` reach the directory by `open()`:
      refused for a URL, as `--create`, prune, repack, check, protect,
      seal, copy into it and `sign` are
    - the cache (`cache_dir`) is only an encrypted repository's today; a
      remote one has it whether encrypted or not, so only new `.idx` files
      are fetched
    - ending the session cannot be done from a signal handler (curl is no
      async-signal-safe call): the child that renews the lease ends it, when
      the pipe from restate closes -- which it does however restate ends,
      `SIGKILL` included
    - a capture that fails removes its packs; through the proxy, ending the
      session does that, so the store's remove of a committed pack is a
      no-op for an `append` session, not a refusal
  - [x] **Reading through the proxy** (3.1.0.0): `src/remote.c`, a store
    that runs curl with a `-K` config file and reads each answer from a
    `-D` header file; snapshots, list, diff, status, du, check, restore
    and copy out of it; `--repository-token-file`, `--repository-ca-file`,
    `--repository-pin-sha256` and their job keys; the session opened before
    the marker is read, its lease renewed and the session ended by a child
    once the run is gone, `SIGKILL` included; a `stat` answered from its
    directory's listing, fetched once; every pack's `.idx` fetched in one
    curl, and cached whether or not the repository is encrypted; 423 and
    503 are exit 5, and a failed run's result carries `proxy_reason`;
    capture refused until 3.2.0.0, and prune, repack, protect, sign, init
    and ingest always. restate-proxy's log no longer names a session's id
  - [x] **Capture through the proxy** (3.2.0.0): an `append` session's
    writes made in a stage on this machine, laid out as the repository is,
    and read from there until sent; each pack's files uploaded and the pack
    committed, in one curl, once its `.idx` is renamed into place; the
    snapshot last, made again under the next name on `409 name-taken`;
    chunk keys placed new; `capture --sign-with` signing the staged index
    before it is uploaded; copy into a proxy too; and `features` saying so
    (`remote_capture`)
  - [x] **Measured: curl stays, no library linked** (2026-11-10, SysManage's
    drill VMs on one 1 GbE bridge, restate 3.2.0.2, an encrypted repository
    of a SysManage server's ~144k paths). A capture of 227.1 MiB new took
    25.2 s with 19.5 s of it CPU: 54 requests, a median 47 ms apart, the
    long gaps (12 s, 6.7 s) restate compressing and encrypting between
    batches. An incremental of 45.4 MiB took 11.2 s through the proxy against
    11.0 s over NFS into the same repository. The small calls cost nothing
    the work does not dwarf. Whole systems on the BSDs, with no NFS to
    compare: NetBSD captured 5 GB in 349 s (301 s encrypted, 10 s
    incremental); OpenBSD 8.0, a laptop on Wi-Fi, captured 767,662 paths
    (59.43 GB read, 39.94 GB new, 13.6 GB sent in 1,163 packs) in one
    session of 6,593 s, bound by its disk and Wi-Fi (about 9 MB/s read)
    rather than by the calls; a one-file restore after it matched the live
    file.
  - [x] **Found by the measurement, fixed:** a one-file restore with
    `check_first` fetched the snapshot's index twice and the same packs
    twice (102 MB for a 13-byte file, in six sessions, each listing the
    repository again). A restore now keeps its repository open for the whole
    run -- its index, its accounts, the check and the putting back are one
    read session -- and a session keeps what it fetches, up to 512 MiB (a
    quarter of the free space where it keeps them, if less), so each file
    crosses the network once; `tests/cli/proxy.sh` counts both, plain and
    encrypted. An encrypted pack is still fetched whole, as it can only be
    decrypted whole. And on NetBSD, curl and the GnuPG tools were not found
    in pkgsrc's `/usr/pkg/bin`, which is now in the list
  - [x] **Every promise above in the test** (2026-11-11): what
    `tests/cli/proxy.sh` did not yet run through the proxy -- `diff` of two
    snapshots, `status` of a tree against one, `du`, `restore --plan`, a
    restore job whose `repository_token_file` is refused once others can read
    it (and the same file on the command line), and a capture stopped by
    `SIGTERM` between a pack's commit and its snapshot's, its session ended
    and its packs taken out at once. Nothing in restate needed changing
- [x] **Limits:** per client, the number of sessions at once, bandwidth by
      hour of day, and a quota hook a multi-tenant host can answer
  - [x] **In the grant** (2026-11-11): `max_sessions` (1 to 1024), past which
    a session is `503 client-sessions-full` -- a 503 so that a restate that
    does not know the reason still takes it as busy, exit 5 -- and
    `bandwidth`, repeatable, `HH-HH RATE` for those hours of the storage
    host's local day and a `RATE` alone for the rest (`64KiB/s` at the
    least, or `unlimited`), ranges never overlapping. The listening process
    gives each request the hour's rate as it finds its session, divided
    among the client's requests being answered then; the connection's
    process paces the body each way to it. A run of restate holds one
    session at a time (measured: capture, restore `--check-first`, diff,
    status, du, check, copy out of and into the proxy), a copy from the
    proxy into it two
  - [x] **The quota hook** (2026-11-11): `--quota-hook PROGRAM`, asked
    before an append session opens and before each upload, with the
    client, its repository and label, and the upload's name and size in its
    environment; exit 0 yes, 1 no (`507 quota-exceeded`, with its first line
    for the person), anything else, a signal or 30 seconds the hook failing
    (500). Run by the listening process, unconfined and never waited for --
    started, its output read as it comes, its exit seen as it is reaped --
    so only the connection that asked waits; `proxy/quota.c`
  - [x] **Said in `features`** (2026-11-12): `restate features --json` lists
    `grant_keys`, every key a grant may use, so a program that writes grants
    (SysManage) gives `max_sessions` and `bandwidth` only to a proxy that
    reads them -- an older one refuses a grant with a key it does not know
  - [x] **The MySQL hook's login under a service** (2026-11-12): run by
    restate-job@ a hook has no HOME, so mysqldump never read root's
    ~/.my.cnf, and a root an install guide had given a password could not
    dump (production, a WordPress host). The hook finds the account's home
    itself, and with no ~/.my.cnf uses Debian's and Ubuntu's maintenance
    login in /etc/mysql/debian.cnf
  - [x] **Repositories on the machine are not captured into another**
    (found 2026-11-12, done 2026-11-13): a capture walked into any directory
    that is a restate repository -- other machines' backups on a host that
    is also a storage host, a USB disk of backups -- and stored them again (a
    lab FreeBSD host read 55 GB of the dev server's repositories and filled
    its storage). Every walk now records such a directory -- its
    `restate-repository` file a regular file saying it is one, of any
    version -- and reads nothing in it, as it does a network filesystem's
    mount point: counted in the summary, said on standard error, and listed
    in the result's `skipped_repositories`. `--include-repository PATH` (a
    job's `include_repository`) walks one all the same, and the index
    records that for verify and status; an index from before, which walked
    them, is verified as it was made. `restate features` says
    `skips_repositories`
  - [x] **The MySQL hook without stopping the server** (2026-11-13): `stop =
    never`, from `/etc/restate/mysql.conf` or `--hook-option
    mysql.stop=never`, as the PostgreSQL hook has -- the single-transaction
    dump alone, uncompressed as `mysqldump.sql`, nothing stopped and the
    server's files left out -- so a public site is not down for the copy.
    Consistent for InnoDB tables only, which the hook and the README say. A
    dump that fails now keeps nothing of itself, and removes the one before,
    either way
  - [x] **A repository not made yet** (2026-11-12): a client whose grant
    names a repository the storage host has not made is answered `404
    no-repository` at its first good token, saying the storage host must
    make it, and its result's `proxy_reason` says so -- not `500
    proxy-failed`, with the reason only in the proxy's log as Landlock
    failing to confine to a directory that is not there
  - [x] **A moment without the proxy** (2026-11-12): a curl run in which a
    request could not reach the proxy (6 or 7, in its exit status or its
    first error: curl goes on through a batch and exits with the last
    request's status) is asked again whole after 1, 2, 4, 8, 15 and 30
    seconds, saying so, before the run fails -- so a pack's commit refused
    for its upload missing is asked again with it. Found in the lab: a
    FreeBSD host on Wi-Fi lost its ARP entry for the storage host 28 minutes
    into a 6 GB capture, failed every connect for 20 seconds, and the whole
    capture with them
  - [x] **Found on the way, fixed:** a capture refused partway through a
    pack's uploads gave its result the `proxy_reason` of the commit after
    them (`invalid`) rather than the refusal (`storage-full`, `too-large`,
    `quota-exceeded`); the first refusal in a batch is now the reason
- [x] **Packages:** `restate-proxy` as a package of its own, beside `restate`'s,
      for every platform restate ships for, with a service for each init
      system installed but not enabled. Built from the same source at the
      same version: a second binary package of the Debian source package
      (so the PPA builds both from one upload), the spec's `restate-proxy`
      subpackage (COPR, OBS and the release's RPMs), the APKBUILD's, a second
      package from `make bsd-pkg` on each BSD, and a formula of its own in the
      tap. A user of its own on each (`restate-proxy`; `_restate-proxy`, uid
      993, on OpenBSD) and a service for its init system: systemd (hardened,
      `StateDirectory`), OpenRC, FreeBSD's rc.d under daemon(8), OpenBSD's
      rcctl, NetBSD's rc.d example, and `brew services`. Its manual,
      `restate-proxy(8)`, is written by hand and checked by lint against its
      `--help`. Every package's verify installs it beside `restate`, starts it
      with a certificate made there and, where curl is, captures through it
      (`scripts/verify-proxy.sh`)
- [x] **Documented:** choosing NFS or the proxy for a repository, the allow
      list, certificates (Let's Encrypt for a public name, or a site's own
      CA), and a route from outside through a firewall, with pfSense's
      HAProxy routing by SNI in TCP mode as the worked example; the README's
      "restate opens no network connection of its own" said again for a
      remote repository, where `curl` does
  - [x] **[docs/proxy-guide.md](docs/proxy-guide.md)** (2026-11-11): NFS or
    the proxy, side by side; setting one up, from `restate init` on the
    storage host to a client's job; the allow list -- writing, checking,
    rotating a token, a grant for one restore, the limits; certificates --
    Let's Encrypt by the DNS challenge on the storage host with a deploy
    hook, a site's own CA by `repository_ca_file`, pinning; and pfSense's
    HAProxy in TCP mode routing by SNI to the storage host, with the
    inspect delay the SNI match needs, timeouts longer than the proxy's,
    and why not offloading, health checks or the PROXY protocol; and what
    crosses the network. The README has a section of its own for it, and
    says `curl` does where restate does not; so does SECURITY.md

## Next — post-quantum key wrapping for encrypted repositories

An encrypted repository's files are each an OpenPGP message whose session
key is wrapped to an RSA key: what a future quantum computer breaks, and a
repository kept for years off-site is exactly what is harvested now to be
decrypted then (CNSA 2.0). Asked for by SysManage (its ROADMAP 28.18).

1. **The library** (released in 5.0.0.2): the pinned OpenSSL 3.5 LTS, statically, on
   every platform (third_party/openssl.pin, scripts/openssl.sh), which
   restate-proxy's TLS moves to as well; `restate --version` runs an
   ML-KEM-1024 + X448 self-test, which every package's check reads. Kept
   current by .github/workflows/third-party.yml: a pull request for each
   new 3.5.x, and a release of it on its own by severity.
2. **The format, `restate keygen` and new repositories** (released in
   5.1.0.0): each file's key wrapped with hybrid ML-KEM-1024 + X448 (OpenSSL's X448MLKEM1024), the
   data in AES-256-GCM segments, no gpg; `--encrypt-to` and `--decrypt-with`
   tell the new keys from OpenPGP ones by content; a new marker line, so an
   older restate refuses the repository rather than misread it -- added by
   restate-proxy too, as it takes the first sealed file in. `du` says each
   key's kind and how the files are wrapped (`openpgp`, `mixed`,
   `post-quantum`), and `features --json` says `encryption.post_quantum`.
3. **`restate rekey`** (released in 5.1.0.0, and 5.1.0.3 for gpg 2.3's
   AEAD packets, EL9's: on a repository's own storage, and through
   restate-proxy with a `rekey` grant): each old file's RSA-wrapped session key
   unwrapped and wrapped again, the OpenPGP data packet kept as it is and read
   with gpg given the key through a pipe (`--override-session-key-fd`);
   resumable, `--dry-run` saying what is left and how old it is, in 30-day
   bands. Re-wrapping, never re-encrypting: a copy already taken stays
   breakable either way. Through the proxy, the client reads each file's
   head alone, unwraps its key where the old secret key is, and sends the
   proxy a new header to put in place of the old key packets -- the old key
   never on the storage, and kilobytes, not the repository, over the network.
   The grant names the keys a header may be sealed to, and the proxy keeps
   what it replaces for `restate rekey --undo` on the storage host.
4. **SysManage's half** (restate's side done; the formats handed over): the
   key format, a capability it can read, and a count of files by wrapping
   per repository. SysManage asks the storage admin before it removes a
   proxy's rekey undo journal, once the repository checks clean with the
   new key, and removes it when told to.

5. **Post-quantum signatures** (built, for 5.2): `restate keygen --signing`
   makes an ML-DSA-87 + Ed448 signing key; `--sign-with` and
   `--trusted-key` take it beside OpenPGP keys, and its signature goes where
   an OpenPGP one does (`index.sig`), so the proxy, `copy` and `export` carry
   it unchanged. `restate features --json` says `signatures.post_quantum`.
   For 5.4, dual signing: `--sign-with` twice signs with an OpenPGP key into
   `index.sig` and a post-quantum key into `index.sig.pq` (an image's
   `restate/index.sig.pq`), which restates before 5.4 pass over; each
   signature present is judged by the trusted keys of its kind, a bad one is
   never outvoted, and at least one has to be judged. `restate sign` adds
   the post-quantum signature to one signed with OpenPGP; `snapshots --json`
   lists each in `signatures`; `features` says `signatures.dual`, and
   `restate-proxy --features` `dual_signatures`.
   Left: `autoinstall`'s installer still takes OpenPGP keys only.
6. **Post-quantum TLS to the proxy** (built, for 5.2): restate-proxy prefers
   X25519MLKEM768 and logs `tls-classical` for each client that made a
   classical key exchange; `--post-quantum-tls require` refuses those (TLS
   1.3 with ML-KEM only). restate says, when a handshake fails, that the
   proxy may require it. For 5.3: restate reaches the proxy with its own
   HTTPS client over the OpenSSL it links, not curl, so it offers
   X25519MLKEM768 first on every system (Windows' Schannel curl made
   x25519); `post_quantum_tls = prefer|require` in `/etc/restate/proxy.conf`
   is applied as it changes; each connection's group is logged with its
   client and kept for `restate-proxy --tls-clients [--json]`; a refusal
   is logged with its reason.
7. **5.5: a rekey keeps signed snapshots signed; a sleeping client's session**
   (built, from SysManage's lab). A rekey rewrites a signed snapshot's
   index, and so left its signatures bad: `rekey --sign-with` (a job's
   `sign_with`) now signs each index it rewrites again, after checking the
   old signature is good by that key, and refuses up front, rekeying
   nothing, if a signed snapshot has a kind of signature it has no key for,
   unless `--drop-signatures` removes them. Through the proxy, the rekey
   session takes the signatures too (`Restate-Takes: signatures`; `--undo`
   puts back the old ones). `restate sign` replaces a same-key signature
   that no longer verifies. `features` and `restate-proxy --features` say
   `rekey_resign`.
   A session whose lease ran out while the client slept was answered `404
   not-found`, which a run took for files not there. restate-proxy 5.5
   answers `session-expired`; restate 5.5 tells the two apart (with an old
   proxy too, by a renew), reopens a read or look session and goes on, ends
   a capture or rekey with exit 5 and `proxy_reason` `session-expired`, and
   renews by the wall clock. A stopped and continued run no longer takes the
   interrupted read for a timeout. `features` says
   `proxy_client.session_recovery`, `restate-proxy --features`
   `session_expired`.
   5.5.0.1: `snapshots --trusted-key` judges each snapshot by what its listing
   read, in its one session -- 40 snapshots through the proxy took 3 min 10 s
   and 81 sessions, now 8 s and one -- and a snapshot whose signatures could
   not be read says so (`signature_error`, exit 2), never that it is unsigned.
8. **5.6: listing and retiring repositories on the storage host** (built,
   at SysManage's request, for decommissioning a machine).
   - `restate repos DIR` lists the repositories under a directory:
     - for each, its identity, encryption, snapshot count, oldest and newest
       snapshot, exact size, whether `protect` guards it, the hosts its
       snapshots' summaries name, and the restate-proxy clients whose grant
       is for it (`--grants DIR`, default `/etc/restate/proxy.d`);
     - it reads no pack, takes no lock, follows no symlink, and enters no
       hidden directory;
     - `--json` gives the same; it exits 3 if some directory could not be
       read.
   - `restate destroy REPO --confirm ID` removes one repository whole:
     - only under the lock a prune takes (exit 5 while anything holds it);
     - a repository `protect` guards only with `--even-protected`;
     - it renames the repository to `.restate-destroying-ID` first, then
       removes the marker, then the rest, so a removal cut off part way is
       listed by `repos` and finished by running `destroy` again;
     - `--dry-run` says what would go; `--json` gives the counts.
   - Neither command works through restate-proxy, which lets no client
     remove anything.
   - `features` says `repos` and `destroy`.
   5.6.0.1: restate-proxy uploads refuse a name that leaves the stage
   (absolute, or with an empty, `.` or `..` part), and open with
   `O_NOFOLLOW`; a proxy URL's scheme is read in any case; EL 8's gcc 8
   builds with `-Werror` again; a wrong passphrase with EL 8's gpg 2.2 is
   no longer blamed on libgcrypt 1.12; the Tumbleweed package check keeps
   manpages whatever its image calls the drop-in that drops them.
   5.6.0.15 (from SysManage's lab): the marker's `post-quantum` line is
   added to the end of the marker in place, where it was written anew and
   renamed over it, which a repository whose directory is append-only
   (`chattr +a`, FreeBSD's `group@:D::deny`) refused even to root: the
   first post-quantum file through the proxy, a capture or a rekey failed.
   A line a crash cut short is finished. `init --encrypt-to` with
   post-quantum keys writes it at once. `features` and `restate-proxy
   --features` say `post_quantum_marker`.

9. **6.0: the virtual machine a machine is rebuilt as, as data** (built, at
   SysManage's request, for its clone-to-VM path, which read the build
   sheet's `virt-install` line with regular expressions).
   - `machine --target vm` adds a `"vm"` object: name, processor, QEMU
     machine, memory and CPUs, the original's (uncapped) and whether
     restate's share capped them, firmware, Secure Boot, `os_variant`
     (libosinfo), disks, network interfaces and MACs, the installer's ISO,
     and `virt_install` as a list of words, without boot media or install
     flags.
   - `--name`, `--memory`, `--cpus`, `--network` (repeatable, one for each
     interface, the last for any more) and `--mac keep|new`, with
     `--target vm`, on `machine`, `buildsheet` and `autoinstall` alike, and
     as job keys; `target`, `arch`, `firmware` and `clones` are `machine`
     job keys too. `--mac keep` gives the VM the original's wired
     interfaces and MACs, and the autoinstall file matches them by MAC; it
     is refused with `--clones`, whose copies have MACs of their own (one
     copy's shows in the JSON).
   - The build sheet's `virt-install` step is written from the same object.
   - `features` says `vm_spec`.
   - From SysManage's lab: where the machine keeps its identity (the same
     machine, or `--mac keep`), the autoinstall file keeps the restored SSH
     host keys. cloud-init's first boot deleted and remade them; it is now
     told `ssh_deletekeys: false`, and still makes any type that is
     missing.
   - From SysManage's lab: `--image-from`'s restate goes in as one
     top-level `write_files` entry (`gz+b64`), written by the live system's
     cloud-init. Before, it was about 120 late-commands of 48 KiB, which
     the installer echoed to its console for a quarter of an hour.
10. **6.0: rekeying a protected repository through restate-proxy** (built,
    at SysManage's request: a rekey of a repository made ready for machines
    only to add to failed on the first file, and left a `.rekey.NAME.PID`
    file the proxy could not remove).
    - Where the proxy's account cannot replace a file (append-only
      directory, FreeBSD delete-deny ACL, protect's flags, or a directory
      not its to write), the proxy stages the header, or a signature, in
      `STAGING/CLIENT/rekey-apply` and answers `202`; nothing is written in
      the repository. The client counts these as `staged`.
    - `restate rekey --apply STAGING/CLIENT REPO` (job key `apply`), as root
      on the storage host, checks each staged header again against the file
      and the undo journal, and puts it in place through the flags. The file
      keeps its owner, mode and flags, as a rekey's rewritten files now do
      everywhere.
    - `rekey --undo` works as before, and discards what is staged and not
      applied.
    - `features` (both programs) says `rekey_protected`.
    - After 6.0.0.1, from SysManage's lab: `--apply` and `--undo` lift the
      flags of a file's directory too (protect's `chattr +i` on a
      snapshot's), and `features` says `rekey_apply_dirs`. What root reads
      of the proxy's staging and undo journal is never reached through a
      link, and only a regular file of the directory's owner with no other
      name is read, opened so that a FIFO cannot make it wait.
    - From SysManage's review: `--drop-undo` refuses an entry of the journal
      that is a link or not a regular file, says so, and leaves it in place.
      `--apply` and `--undo` say "a link is not followed" of a directory of
      the staging they will not enter.
    - From SysManage's question about copies: a rekey writes a pack's `.sum`
      again with its content (an older one left it stale, which a keyless
      check took for damage; `restate rekey` on the storage host repairs
      it, `sums_rewritten`), and `copy` from a rekeyed repository gives what
      the copy has already the source's headers and signatures, through the
      proxy in a rekey session (`rewrapped`, `staged`). `features` says
      `rekey_sums` and `copy_rewrap`.
    - At SysManage's request, for a tenant taking a repository over with a
      key of their own: `rekey --rewrap` moves a repository from one
      post-quantum key to another (job key `rewrap`), each header opened
      with the old secret key and made again for the new keys, the data
      unchanged, here or through a proxy that says `rekey_rewrap`; `--undo`,
      `--apply` and `copy` take such headers too. Bryan's decision: never
      to an OpenPGP recipient, which would move files back from
      post-quantum; a tenant brings a `restate keygen` public key instead.
11. **FreeBSD's and OpenBSD's unattended restore** (built, at SysManage's
    request: its rebuild of a BSD machine stopped where the installer did).
    - `autoinstall` for FreeBSD and OpenBSD takes `--image-from`,
      `--image-at` and `--first-boot`. The restore runs at the new system's
      first boot, where the network is up:
      1. the package manager's settings;
      2. the packages installed by hand;
      3. the files, keeping the new install's fstab and boot settings;
      4. the secrets and the image removed whatever happened, then a reboot.

      At the next boot the `--first-boot` files run. Each step is recorded
      in `/var/db/restate-rebuild/status.json`, and nothing runs twice.
    - FreeBSD: the bsdinstall script's own part writes the files and an
      rc.d script. OpenBSD: `--site-set FILE` (job key `site_set`) writes
      the site set, whose `install.site` queues the script in
      `rc.firsttime`. install.conf lets through that one set unverified, so
      the release's `SHA256.sig` still checks the rest.
    - `--sets-url URL` (job key `sets_url`): the installer's sets from a
      mirror. With `--json` and `-o`, the site set's name and SHA-256 are
      printed.
    - The kit's restate must be the target system's own build (its ELF
      note) and the target processor's.
    - `features` says `bsd_unattended`. NetBSD (sysinst reads no answers)
      and macOS stay on the build sheet for now.
    - From SysManage's lab: an OpenBSD disk's description records whether
      its disklabel is in a GPT or an MBR (`table.outer`, `gpt` or `mbr`),
      read from the disk's first sectors at capture, so the build sheet's
      `fdisk` and install.conf's whole-disk answer no longer guess from an
      EFI system partition (an older capture still does).

## Done — 0.1

- [x] The classification rules: ephemeral, expendable, baseline, state; built-in
      sets for Linux, FreeBSD, OpenBSD, NetBSD and macOS; site rules files
- [x] A walk that cannot be redirected by symlinks or races, and is bounded
- [x] The index: JSON with every path's type, class, mode, owner by id and by
      name, size, link count, device and inode, the four timestamps to the
      nanosecond, the SHA-256 of every file, and exact bytes for non-UTF-8
      names
- [x] Images: a `.tgz` with `index.json` first and the content of everything
      kept, restorable by hand with `tar -xzpf`
- [x] `capture`, `scan`, `diff`, `verify`, `classify`, `rules`
- [x] Dev-mode build and install on Ubuntu 26.04, any Linux, the BSDs and macOS

## How the baseline is decided

The baseline is **not** the installer that originally built the machine. A
machine is upgraded after it is installed — package updates every week,
release upgrades every few years — and a machine installed from 22.04 and now
running 26.04 would differ from its installer in nearly every file. Instead:

- **The baseline is the vendor's files for the packages installed now**, at
  the versions installed now. Every package manager already records those
  digests (dpkg's `md5sums` and conffile digests, rpm's database, FreeBSD
  pkg, OpenBSD and NetBSD `+CONTENTS`); for a base system that is not
  packaged (OpenBSD and NetBSD sets, FreeBSD `base.txz`), it is the release's
  signed sets plus the recorded patch level.
- **The original install is history**, recorded (`/var/log/installer/media-info`,
  `initial-status.gz`) but never compared against.
- **Upgrades are therefore not changes.** A file that matches its package's
  digest is listed as "package X version Y, unmodified" and not stored, before
  an upgrade and after it; `diff` reports `upgraded X 1.2 → 1.3` rather than
  every file the upgrade touched.
- **Getting the exact version back at restore is the hard part.** The regular
  archive serves only the latest version. Ubuntu's snapshot archive can serve
  older states, but only back to when its history begins, so it is a
  convenience, never a dependency. At capture, restate works out — offline,
  from apt's own lists — whether each installed version can still be fetched:
  if not (superseded, from a PPA or third-party source that prunes old builds,
  or installed by hand), it keeps the `.deb`; if even that is gone, the files.
  A capture says plainly what a restore could not reproduce exactly.

## Then — the package baseline (Ubuntu first)

What the first full restore -- this laptop, rebuilt into a VM from its image,
2026-10-06 -- showed this stage has to do. Of 234 packages installed by hand,
156 were missing afterwards (Postgres, Docker, VS Code, Chrome, libvirt and
QEMU, OpenJDK, Node.js, compilers, nordlayer ...), with 1,622 dependencies
under them; the third-party APT sources (Chrome, VS Code, HashiCorp,
NodeSource, Tailscale, a PPA ...) came back with /etc, so the names alone
would bring most of it back. Units enabled for programs no longer installed
fail at boot until their packages return. And two things restored on their
own did harm, and are now left out until this stage puts them back properly:
/etc/alternatives (392 links into missing packages, `awk` among them) and
snapd's database without its snaps (32 snaps listed, 48 mount units failing).

Then the 156 were installed by name, in that VM, from the restored sources:
144 came back. What did not, and what went wrong, is this stage's to-do list:

- Repository keys: five sources (NodeSource, HashiCorp, nordlayer, Tailscale,
  VS Code) name keys under /usr/share/keyrings -- baseline, so not kept --
  and were refused as unsigned. Every source's key has to be recorded, from
  wherever its signed-by points.
- Origins: with NodeSource refused, nodejs quietly came from the Ubuntu
  archive instead, another version. Each package's origin (and version) has
  to be recorded and insisted on.
- Packages from no repository at all -- chef, osquery, otelcol-contrib,
  veracrypt, zoom, installed from downloaded .debs -- cannot be found by
  name: keep the .deb, or where it came from.
- Order: packages first, then the kept files. Laying the files down first
  made three packages fail to configure: a conffile dpkg stopped to ask
  about (fwupd), and a file already where libvirt places a diversion. When a
  package's own conffile and the kept one differ, the kept one wins.
- /etc/alternatives: the manual choices among them have to be put back after
  the packages providing them are installed.

- [x] **System identity:** distribution, release, architecture, the original
      install media, and the type — desktop, server, minimal, cloud — from
      the installed metapackages (the machine description's "system")
- [x] **Every package manager detected:** apt/dpkg, snap, flatpak, rpm,
      pacman, apk, nix, guix, Homebrew, pip, npm, cargo, gem, conda, FreeBSD
      pkg, OpenBSD and NetBSD packages, macOS receipts — which are present
      ("managers" in the inventory, `restate packages`)
- [x] Inventories of apt, snap, flatpak, pip, npm, cargo, pipx, gems, and
      OpenBSD and NetBSD packages
- [x] **Inventories of the rest:** rpm and FreeBSD pkg (asked of `rpm` and
      `pkg`, on the running system: their databases are SQLite), pacman,
      apk, OpenBSD packages and pkgsrc with what was asked for and what came
      as a dependency, Homebrew formulae and casks, conda environments, Nix
      and Guix profiles, macOS receipts; and each in the build sheet
- [x] **The apt inventory:** every package, version and architecture; manual
      or automatic; held or half-configured; the repositories each installed
      version can be had from, or that none can — superseded, or installed
      from a `.deb`; every source definition, in either format, and every key
      apt trusts, whole, from wherever signed-by points
- [x] **The inventory in the build sheet:** /etc/apt and the keys outside
      it, then the packages installed by hand pinned to their versions, holds,
      the ones no repository has; snaps, flatpaks, pip, npm, pipx, cargo, gem
- [x] **The inventory in the autoinstall file:** snaps in its snaps
      section; with `--image-at`, the rest as late-commands, then the files
      and the boot files, so an unattended rebuild comes up as it was
- [x] **Package-aware capture:** unmodified package files listed, not
      stored; modified ones (including edited conffiles) and files no
      package owns stored -- dpkg's md5sums and conffile digests, with
      diversions and merged /usr; what packages' scripts generate made
      expendable by rule; `--rules-only` to turn it off
- [x] **The same for rpm, FreeBSD pkg, pacman, apk, OpenBSD and NetBSD:**
      rpm's and pkg's digests asked of their tools (SHA-256, MD5, pkg 2.8's
      BLAKE2b), pacman's mtree, apk's SHA-1, `+CONTENTS` and pkgsrc's
      `+INSTALL` copies; on the BSDs only the packages' prefix is theirs
- [x] **Package-aware diff:** `diff --packages` -- each package installed,
      removed or upgraded (apt and snap) a line of its own, with the number of
      files its change accounts for, and only the file changes no package
      accounts for listed besides
- [x] **Fetchability:** `capture --keep-local-packages` keeps the `.deb` of
      each installed version no repository has, from apt's cache (warning,
      with the `dpkg-repack` that puts one there, of each it cannot), and the
      `.snap` of each snap installed from a file
- [x] **Versions the archive has moved on from**, from its snapshot as of
      the capture (`--exact-versions`: `apt-get --snapshot`, which reaches
      snapshot.ubuntu.com and snapshot.debian.org), where apt can; the newer
      version otherwise, and by default, as a security update would
- [x] Versions that had already left the archive when they were captured
      (`"superseded"`), from the snapshot of a time they were in it: the
      inventory records where the newer version is and when this one was
      installed, and `--exact-versions` and `baseline fetch` take it from the
      archive's snapshot as of then
- [x] **Repositories apt can no longer use:** each source's index as apt
      last fetched it (InRelease, or Release and Release.gpg) checked with
      gpgv against the keys the source names -- armored ones too -- and its
      Valid-Until against the clock; each one apt cannot use gets a
      "problem" in the inventory, and capture warns -- the second rebuild
      found HashiCorp and NordLayer refused, as they had been on the laptop
      for months, unnoticed
- [x] **The same against what each source serves today** (`--fetch-sources`,
      with curl): each source that passes is fetched again and checked the
      same way, so a vendor that changed keys since the last `apt update` is
      caught before the rebuild
- [x] **The image in parts:** the index, a kit (/etc/apt and the kept
      packages) and the files, each compressed (and encrypted) on its own in
      an uncompressed tar, so a rebuild has the kit in seconds rather than
      after a pass over the whole image; `--deb NAME=FILE` for a package
      dpkg-repack cannot rebuild
- [x] snap revisions, channels and confinement; flatpak apps, branches and
      remotes
- [x] /etc/alternatives: the manual choices recorded, and set again once the
      packages providing them are installed

## Then — the machine underneath

- [x] **Storage layout** in the index, and `restate machine`: disks,
      partition tables, LVM (from its text metadata), LUKS (cipher, UUID —
      never keys), software RAID, filesystems with UUIDs and labels, mounts,
      `fstab`, `crypttab`, swap, UEFI or BIOS and the boot loaders, hardware
      and network interfaces — on Linux
- [x] The BSD storage equivalents in the machine description: FreeBSD's GEOM
      configuration (GPT, MBR, GELI), OpenBSD's disklabels, NetBSD's wedges
      and disklabels; hardware, interfaces and mounts from sysctl,
      getifaddrs and getmntinfo; a description without disks on macOS
- [x] Build sheets for the BSDs: `gpart`, `geli`, `newfs` and `zpool` on
      FreeBSD; `disklabel` and `newfs` on OpenBSD; `gpt` and `newfs` on NetBSD
      (2026-11-13). FreeBSD's from the memstick's shell -- GPT labels kept,
      GELI, UFS or the pool and its mounted datasets, the sets unpacked, the
      boot code or EFI loader; OpenBSD's label from an autoallocation
      template, the installer doing the rest; NetBSD's wedges by name. The
      description records GEOM's labels and OpenBSD's DUIDs for it
- [x] **`restate installer`**: which installer matches the machine — release,
      architecture and type (server, desktop, …) — with its official download
      URL, its checksum and the vendor's signed checksum file. Ubuntu done;
      the other systems follow their package baselines
- [x] **`restate installer fetch`**: download it into the cache
      (`/var/cache/restate/installers`; `/Library/Caches/restate` on macOS;
      overridable), verify the checksum file's signature against the vendor's
      key and the image against the checksum, resume an interrupted download,
      skip one already verified, and say how to write it to a USB stick.
      Downloads are done by `curl` and signatures checked by `gpgv`, each run
      as a separate process from a fixed system path with no shell — the way
      gzip is — so that restate itself still links only libc and contains no
      TLS or OpenPGP code of its own. Vendors that sign some other way are
      handled in their own terms (OpenBSD signs with `signify`)
- [x] **`restate buildsheet`**: a plain-text runbook to rebuild the machine —
      the hardware it came from and what a replacement needs; the commands to
      recreate partitions, LUKS, RAID, LVM, filesystems and swap with the same
      UUIDs; how to drive the installer onto that layout; then the restore
- [x] **Unattended rebuilds:** a generated Ubuntu autoinstall file — storage,
      locale, keyboard, time zone, identity, network, SSH server
- [x] The autoinstall file's packages: PPAs and keys, the recorded packages,
      `restate restore` at the end (with the package baseline, above)
- [x] `bsdinstall` and OpenBSD `install.conf` equivalents (2026-11-13):
      `restate autoinstall` on FreeBSD writes a bsdinstall script --
      PARTITIONS, or zfsboot's settings and the mounted datasets -- and on
      OpenBSD an install.conf with its disklabel template; each installs the
      system and stops, the restore the build sheet's. NetBSD's sysinst reads
      no answers
- [x] **Moving between bare metal and a virtual machine**: `buildsheet` and
      `autoinstall` take `--target vm` or `--target metal` and account for
      what changes — the storage and network drivers the initramfs needs
      (virtio, NVMe, RAID controllers); UEFI or BIOS, and the partitions each
      needs (an EFI system partition, a BIOS boot partition); device names
      (`/dev/nvme0n1` becomes `/dev/vda`) and network interface names and MAC
      addresses, with the netplan configuration remapped; a disk sized to the
      space actually used rather than to the old drive; hardware-specific
      software swapped (microcode, RAID and IPMI tools, sensors, GPU drivers
      out; `qemu-guest-agent`, `open-vm-tools`, Hyper-V daemons in — or the
      reverse); LUKS volumes unlocked by the old machine's TPM, which will not
      unlock anywhere else; locally enrolled Secure Boot keys; time sync and
      the hibernation resume device. For a VM, a ready-to-run definition of
      the machine itself (`virt-install`), sized from the captured CPUs,
      memory and used space. The machine description already records whether
      it is virtual and on what, and the space used on each filesystem
- [x] Changing firmware mode on the way (BIOS to UEFI, or back):
      `--firmware uefi|bios` with `--target`, an EFI system partition in place
      of GRUB's BIOS boot partition (or added in front, on MBR), or the other
      way
- [x] **Image encryption at rest**: an image can hold key files (a LUKS key
      under `/etc`), so `capture --encrypt-to KEYFILE` encrypts it to OpenPGP
      public keys, with gpg in the same pipe as gzip; every command reads an
      encrypted image directly

## Then — putting it back

- [x] **`restate baseline fetch`**: the exact packages, verified against the
      vendor's signed archive -- the index by gpgv against the source's keys,
      the list by the index's digest, each `.deb` by the list's -- into
      `/var/cache/restate/baseline` (`/Library/Caches/restate` on macOS), from
      the archive's snapshot where it has moved on; itself expendable, so never
      inside an image
- [x] **`restore`, the files:** every member checked against the index -- a
      file renamed into place only if its digest matches, a member the index
      does not list refused -- written beneath the root without following a
      symlink, with owners, modes, nanosecond times, hard links and device
      nodes; `--exclude`, `--dry-run`; the restate binary in the kit, so the
      build sheet and autoinstall file restore with it
- [x] **Owners by name, and the accounts:** the image's /etc/passwd,
      /etc/group and shadows (from the kit) merged with the new system's --
      its numbers where both have a user, the old passwords, homes and
      shells -- every owner mapped by name; `--numeric-owner`; the
      autoinstall file's account is the old machine's first person
- [x] **`restore --packages`**: onto a fresh install, add the recorded sources
      and keys, install the recorded packages at their versions (from the
      archive, the snapshot archive, the baseline or kept `.deb` files), mark
      each installed by hand or as a dependency as it was, remove what the
      vendor ships and the machine did not have (never the kernel, boot
      loader, firmware or microcode), lay down the kept content, and restore
      owners -- mapped by name -- modes, times and attributes
- [x] **Signed images, and a restore that refuses a tampered one.**
      Encryption is not authentication: `--encrypt-to` needs only a public
      key, so anyone holding it can make an image that decrypts cleanly. So:
  - `capture --sign-with KEYFILE` signs the image with an OpenPGP secret
    key (gpg, in its own throwaway home, as encryption does), and `restate
    sign IMAGE` signs one already written, in place, so a capture run from
    cron needs no secret key on the machine. The detached signature is the
    archive's last member, `restate/index.sig`, over the index part exactly
    as stored -- compressed, and encrypted where the image is -- so it covers
    every kept file's digest, owner, mode and path, and checking it decrypts
    nothing.
  - `restore`, and `verify` and `diff` with `--trusted-key KEYFILE`, check it
    with gpgv before reading anything else, and match the index then read
    with the bytes checked. They say who signed the image, and when and on
    which host it was captured.
  - `restore` refuses an image that is unsigned, badly signed or signed by
    a key not trusted, with exit status 4, naming the failure;
    `--allow-unverified` overrides that for one run, on the command line
    only, with a warning. Each file is still checked against its digest as
    it is put in place, and one that does not match is refused.
  - The build sheet and autoinstall file pass restore `--allow-unverified`,
    or with `--trusted-key` the same keys -- the autoinstall file carries
    them itself.
- [x] A restore that reads the whole image before writing anything, so a
      damaged one is refused whole rather than restored as far as it is
      whole: `restore --check-first`, which reads it twice
- [x] Extended attributes, POSIX ACLs and file capabilities (Linux xattrs,
      macOS xattrs, FreeBSD and NetBSD extattrs), set after the owner, with
      an ACL's users and groups mapped by name; hard links as links; users
      and groups the image's owners depend on
- [x] Every ACL Ubuntu has: POSIX ACLs, on ext4, XFS, Btrfs and ZFS
      (`acltype=posix`), all of them extended attributes, above. OpenZFS on
      Linux has no NFSv4 ACLs (`acltype=nfsv4` is FreeBSD's alone)
- [x] ACLs that are not extended attributes (2026-11-17): NFSv4 ACLs on
      FreeBSD (ZFS, and UFS with `tunefs -N`) and NetBSD (FFS), and macOS's,
      recorded in the index as `acl` text in setfacl(1)'s words, set after
      the mode with users and groups mapped by name, one from the other kind
      of system set where it can be said whole; `acl` in diff, verify and
      status where both sides record them. Linux's follow once OpenZFS has
      NFSv4 ACLs
- [x] **Air-gapped rebuilds:** `restore --packages --offline`, with no network
      at all -- every apt package from the baseline and the kept `.deb`
      files, apt given a repository of them, indexed with `dpkg-deb`, in
      place of every source it has, with lists of its own; the snaps the
      image keeps from their files, and what needs a store said and left out
- [x] **A restore onto a machine laid out afresh:** the machine's own
      `/etc/fstab` and `/etc/crypttab` kept where the image's name disks it
      does not have (`--image-fstab` to put them back all the same); a
      package installed already at a newer version than recorded left at it;
      a hard-linked file already in place under every name left as it is
- [x] `status`: what has changed since the last capture, quickly -- verify's
      comparison, reading only what size, times and inode say changed

## Then — captures on a schedule

So that a capture can run from cron, unattended, and keep running every
night without the disk filling up.

- [x] **Detecting what is live** (libc only, from `/proc`): PostgreSQL,
      MySQL and MariaDB, MongoDB and Redis by their data directories, QEMU
      VMs by the disks and NVRAM they hold open for writing, LXD containers,
      and Docker's volumes while a container runs. `capture` warns of each
      one, naming the command that would stop it
- [x] **Quiescing, through hook scripts** (`capture --quiesce`). restate
      itself still runs no administration tools: it runs root-owned hooks
      from `/etc/restate/hooks.d` (directory and scripts owned by root and
      writable by no one else, as with the programs it runs), and ships
      ready-made ones for PostgreSQL, MySQL/MariaDB, MongoDB, Redis, libvirt,
      LXD and Docker in `libexec/restate/hooks`, which a site can add to or
      replace. A database's hook dumps it into a directory the image keeps
      (`pg_dumpall`, `mysqldump --single-transaction`, `mongodump`) and stops
      it; the PostgreSQL hook stops the services listed in
      `/etc/restate/also.d/postgresql` before it, and starts them after
- [x] **Just in time**: the walk leaves each live thing's files to the end,
      then for each in turn pauses it, copies its files and resumes it, so it
      is down for the time its own files take to copy, not the whole capture
- [x] **Always put back**: resume is run whether pausing worked or not, the
      signals that would end restate are held while a thing is paused (a
      Ctrl-C reaches the hook, and stops what is left), and every pause and
      resume is said and logged to syslog for a cron job's benefit
- [ ] Hooks for other platforms' services, and detection beyond Linux
- [x] **A repository** instead of a growing pile of `.tgz` files
      (`restate init`; `capture -o REPO`): file content stored once, by
      SHA-256, in gzip'd packs, and each capture a snapshot -- an index
      pointing into them, signed like an image's
- [x] **Incremental runs**: a file whose size, mtime, ctime and inode match
      the last snapshot is not read again, its recorded digest is trusted (as
      `git status` and rsync do), so the first capture takes as long as today
      and later ones only as long as what changed
- [x] `restate snapshots`; `restate prune --keep-last N --keep-daily N
      --keep-weekly N --keep-monthly N`, which drops old snapshots and the
      content no remaining one refers to; `restate export SNAPSHOT -o FILE.tar`
      for the portable single file, and the one the build files are made
      from; `REPO::NAME` read wherever an image is -- `restore`, `diff`,
      `verify`, `status`, `packages`, `installer`, `sign`
- [x] Content-defined chunking, so a large file that changes a little -- a VM's
      disk -- is stored as the pieces that changed rather than whole again:
      FastCDC, chunks of a quarter to four mebibytes averaging one, in 32 MiB
      packs read a few at a time, each forward; a 1.3.0 repository's whole-file
      packs read as one-chunk files
- [x] Encryption per pack with the same `--encrypt-to` keys, so a
      repository can sit on untrusted storage: `init --encrypt-to`; packs,
      their indexes and snapshots' files encrypted, gpg after gzip; the keys
      given on each capture and prune, never read from the repository; a
      capture needing no secret key, from the machine's own cache of what it
      wrote
- [x] Chunk boundaries that depend on a key of the repository's, as restic's
      do, so that the sizes of the chunks in an encrypted repository say
      nothing about known files: `chunk-key`, encrypted to the repository's
      keys and kept in the capturing machine's cache
- [x] **Locks**: one capture or prune on a repository at a time, one
      `capture --quiesce` on a machine at a time, and exit status 5 for a run
      that found the lock taken; `--syslog` for one key=value line a
      monitoring system can match on as each capture and prune ends
- [x] **`restate check REPO`**, as `restic check --read-data`: every pack
      read through and every chunk checked against its digest -- against the
      repository's own pack indexes, never this machine's cached copies --
      every snapshot's index and kit read, and every file each needs found
      whole; damage said by pack and by file, exit status 3. `--read-all` reads
      every snapshot in full as restore would, a test restore that writes
      nothing; `--syslog` for cron and monitoring. ZFS finds bit rot on the
      disk; this finds a pack that was written wrong

## Then — stamping out copies

A capture of one machine that does "the thing", rebuilt as N machines — for
scalability tests, labs, classrooms. The work is in making each copy its own
machine rather than N copies of one:

- [x] **An `identity` class**, with built-in rules for what must be unique per
      machine: the hostname; `/etc/machine-id` (systemd-networkd and
      NetworkManager derive the DHCP client identifier from it, so clones
      that share one can be handed the same address); SSH host keys; the
      systemd random seed and credential secret; cloud-init instance state;
      DHCP leases; Tailscale and WireGuard node keys; container runtime and
      orchestrator node IDs (Docker, kubelet, k3s, LXD, Incus); MySQL's
      `server_uuid`; the Ubuntu Pro machine token; configuration-management
      and monitoring-agent IDs (Puppet, Salt, Chef, Wazuh, Netdata, the
      SysManage agent's). Sites add their own with `identity PATTERN`.
      Identity files are still captured, so an ordinary restore brings the
      same machine back; an image records them as state with an `identity`
      mark, so an older restate still reads it
- [x] **`restate restore --as NAME`**: leave the image's identity out, keep
      the machine's own where it has one, and where what it has is the
      image's (the same machine, or a copy of its disk) make a new
      machine-id, random seed and SSH host keys and remove the rest for
      their services to make anew; set the host name, in `/etc/hostname`
      and `/etc/hosts`
- [x] **`restate autoinstall IMAGE --clones clones.csv`**: one autoinstall
      file for every copy (host name, address, gateway, name servers, the MAC
      address or disk serial to match on); its early-command finds which copy
      the machine is, so N machines boot one installer and each comes up as
      itself
- [x] A PostgreSQL cluster's system identifier, which only `initdb` sets:
      `restore --as` says, for each cluster the image keeps (its
      `global/pg_control`), that to replication it is the original's, and an
      autoinstall file of copies says the same -- a copy that is to
      replicate is made a standby with `pg_basebackup`, not restored

## Done — 2.0: run by other programs, stored on other machines

restate is still a tool a person runs by hand or from cron. 2.0 adds what a
program running it on many machines needs, all of it off unless asked for:

- [x] **How a run ended, for a program:** `--result FILE`, one JSON object
      written atomically when any command ends -- the status and exit status,
      what it did, every path it could not read and why, every hook's pause
      and resume, every warning -- and `--json` for `snapshots`, `diff`,
      `verify`, `status`, `du`, `estimate` and `features`; the exit statuses
      written down as a contract
- [x] **Progress for a program:** `--progress=json` and `--progress-file`
- [x] **Jobs:** `restate run JOBFILE`, a typed, root-owned file in place of a
      command line, which can name no program; `restate-job@.service` and
      `.timer` to run one, on a schedule or on demand
- [x] **`restate features --json`:** what this restate can do
- [x] **Repositories on a file server:** locks a capture over NFS and a prune
      on the server both see; nothing required to be root's; a capture that
      only adds files, and `--append-only` to hold it to that;
      `--tmpdir` for an image's staging
- [x] **The storage's own checks:** a `.sum` beside each pack and a list of
      packs in each snapshot, neither saying anything of what is in them;
      `check --metadata-only`, `prune --whole-packs`, `copy` and `du` without
      any key; `check --record` to find what was removed or changed since
- [x] **Quiescing what `/proc` does not show:** `--quiesce-with NAME`, a hook
      asked which paths it covers; hooks for UniFi Network and Nextcloud; a
      failed pause makes the capture incomplete
- [x] **A file back without the whole machine:** `restore --include`, with
      the plan in the result of a dry run
- [x] **Keys, unattended:** `--passphrase-fd`, the passphrase given to each
      gpg on a pipe of its own
- [x] **`restate estimate`:** how much a first capture would keep, by
      directory
- [x] **Hooks told what one job wants** (3.0.0.0): `--hook-option
      HOOK.KEY=VALUE` (a job's `hook_option`), read over the hook's own file;
      a pause that answers `leave-out` has its paths left out of the capture,
      its dump the copy, and the result says so
- [x] **A database that is never stopped** (3.0.0.0): the PostgreSQL hook's
      `stop = never`, an uncompressed `pg_dumpall` and the cluster's files
      left out
- [x] **OpenBao** (3.0.0.0): `--quiesce-with openbao`, a raft snapshot with
      nothing stopped, or file storage stopped, started and unsealed again

## Then — other systems

restate is Linux first, and Ubuntu first of all. The rest of it is the same
program on each system, with what is particular to each kept in its own
place:

- [x] **A repository format free of any system's assumptions**, so one
      repository can hold captures of Linux, the BSDs, macOS and Windows, on
      any storage, a NAS share among them. Packs and snapshots are plain
      files with names restate chooses (digests, sequence numbers and UTC
      times, in letters, digits, `.`, `-` and `_`); paths, their bytes and
      case, owners, modes, times and every other kind of metadata stay data
      inside the index, never left to the filesystem the repository is on.
      Held to by `tests/cli/share.sh`: a repository captured into, pruned,
      repacked and restored from reads back bit for bit, and every name in
      it is short, portable, unique without case and none Windows reserves,
      with nothing but plain files with one name -- run by `make test-cli`
      on the local filesystem (case-insensitive on macOS), and by CI on
      exFAT, FAT and an SMB share that ignores case. Where a filesystem has
      no record locks (FUSE) restate takes `flock` alone, and where it has
      no hard links the chunking key goes in place without one. **Every
      change to what a repository holds keeps to this**
- [ ] **Each system's `--quiesce`**: a capture read from a snapshot of the
      filesystem rather than from services paused one by one -- Volume
      Shadow Copy on Windows, APFS local snapshots on macOS, ZFS and UFS
      snapshots on the BSDs, ZFS on Linux too -- so everything is copied as
      it was at one moment. ZFS done (2026-11-18): `capture --from-snapshot`
      snapshots every dataset at or under the root, one atomic `zfs snapshot`
      a pool, reads each through `.zfs/snapshot`, records the live paths,
      reads what is not ZFS as it is, pauses `--quiesce`'s services only
      while the snapshots are taken, and destroys only its own, by name,
      after a Ctrl-C too. UFS done (2026-11-18): mksnap_ffs into each
      filesystem's .snap, attached read-only with mdconfig and mounted
      read-only under /var/run, unmounted, detached and removed after; .snap
      and .sujournal left out of every FreeBSD capture. APFS done
      (2026-11-19): tmutil localsnapshot, the Data volume mounted with
      mount_apfs under /var/run and read there -- through the firmlinks
      too -- the sealed system volume read as it is, Full Disk Access
      checked first, and deleted after by its date; only what the rules
      leave in is snapshotted, on every system. Windows' VSS to come
- [x] **The database hooks off Linux** (2026-11-30): PostgreSQL, MySQL,
      MongoDB, Redis, UniFi and OpenBao stop and start their services by
      each system's own means -- rc.d's service on FreeBSD and NetBSD, rcctl
      on OpenBSD, launchd on macOS (Homebrew's jobs booted out and
      bootstrapped) -- through hooks/lib/service.sh, which RESTATE_HOOK_LIB
      names; PostgreSQL's finds its cluster from ps (data_directory where
      there are two), runs its tools as the data directory's owner, and
      names its paths for --quiesce-with. Proved against throwaway clusters
      on OpenBSD 8.0, FreeBSD 14.4 and macOS 15 (pg_ctl and launchd);
      NetBSD by stand-ins. Detecting what runs without --quiesce-with is
      still /proc's, Linux's, alone
- [x] BSD file flags (2026-11-13): chflags(1)'s, recorded by name in the
      index ("schg,nodump") on the BSDs and macOS, set last on restore after
      every content, owner, mode and time, a file in the way thawed to be
      replaced; `flags` in diff, verify and status where both sides record
      them; counted and said where they cannot be set
- [x] macOS Full Disk Access (2026-11-17): a capture of the Mac it runs on
      opens macOS's privacy database first, and where macOS refuses it, warns
      that what macOS keeps private will be missing and where Full Disk
      Access is granted; after the walk it counts the paths macOS refused
      (EPERM), and the result says `full_disk_access`, true or false
- [ ] **Each system's metadata**: NTFS ACLs (security descriptors) and
      alternate data streams, with Windows (below). macOS extended attributes
      are read and restored already; BSD file flags are done (above); NFSv4
      and macOS ACLs are above, under putting it back
- [x] **Windows, first part** (2026-11-30): restate.exe for x64 and Arm64,
      one codebase (src/win: POSIX made of Windows' own calls), capturing
      and restoring files with NTFS's metadata -- security descriptors as
      SDDL, attributes, alternate data streams, links -- into the same
      repositories and images, through restate-proxy with Windows' own
      curl, from Volume Shadow Copies (`--from-snapshot`); Windows' rules;
      restate's own gzip (src/deflate.c); unsigned MSIs for both processors,
      built, installed and tested by each release; CI on both
- [ ] **restate-proxy on Windows**: the storage side, a repository served
      from a Windows machine -- its TLS (Schannel or a static OpenSSL), its
      grants and staging held to ACLs rather than modes, and a service of
      its own
- [ ] **Windows** (on hold): paths compared without case, as NTFS does, so
      two paths captured elsewhere that differ only in case are said to
      collide rather than one overwriting the other; long paths, past
      `MAX_PATH`, through the `\\?\` prefix; and a Windows build of restate
      itself. More a second program than a port: what makes a Windows
      machine different from a fresh install is in the component store, the
      MSI and AppX databases, winget and the registry rather than in package
      managers' file lists; it is rebuilt with unattend.xml and winget rather
      than an autoinstall file; and it has no POSIX owners, modes or
      fork/exec. It shares the repository format (kept free of Unix's
      assumptions for it, above), the tar and gzip code and the index

## Then — other processor architectures

restate is portable C that links only libc, built and tested on amd64 and
aarch64 natively and on the others under QEMU:

- [x] **arm64** (aarch64), **ppc64le**, **riscv64** and **s390x**
      (big-endian): built and the unit and end-to-end tests run on each in
      CI, natively for aarch64 and in an Ubuntu container under QEMU for the
      rest; then `tests/cli/cross.sh` has each read what the amd64 build
      wrote -- an image, a repository both capture into, prune and check, an
      encrypted one -- and the other way round, so s390x proves every
      on-disk format the same bytes whichever byte order wrote it. (QEMU's
      s390x `fstat` drops nanoseconds, where `lstat` and `statx` keep them;
      the tests allow for it there and nowhere else)
- [x] **Each architecture's names**: the kernel's, Debian's (`arm64`,
      `ppc64el`), RPM's and each BSD's, and an ELF header's machine number,
      mapped to one another in one table (`src/arch.c`); a machine
      description records restate's own spelling (`arch`) beside the
      kernel's, and `baseline fetch --arch` fetches each package's build for
      another processor, through the `binary-ARCH` lists of Ubuntu's ports
      archive where that is where they are
- [x] **The installer and the boot underneath**: `installer --arch`; the
      boot each processor uses -- GRUB from the ESP on arm64 and riscv64, a
      PReP partition for POWER's Open Firmware, petitboot's none, zipl on
      s390x -- recorded (the firmware mode, GRUB's platforms, zipl) and
      rebuilt, the partition one needs taking the place of another's; the
      VM QEMU's machine for the processor; and IBM Z's DASD and zFCP disks
      recorded by their addresses, brought online with `chzdev`, a DASD
      formatted with `dasdfmt` and partitioned with `fdasd` (curtin's
      `vtoc`)
- [x] **A capture moved across architectures**: `buildsheet` and
      `autoinstall --arch`, with the packages reinstalled as the new
      processor's builds by name; capture records the processor of every
      ELF program it keeps, the build sheet names those no package installed
      as needing a rebuild, and restore leaves a changed program of a
      package as the new machine's package has it, warning of the rest

## Packaging

- [x] A Launchpad PPA for Ubuntu (`ppa:bceverly/restate`): 22.04, 24.04 and
      26.04, from signed source packages the release workflow uploads once
      the package has installed on clean Ubuntu; `make deb`, `deb-source`
      and `deb-sbuild` by hand
- [x] Binary packages for every supported release of FreeBSD, OpenBSD and
      NetBSD on each release, built in that release's VM with its own package
      tool from the release's tarball, installed, checked and removed there
      first; `make bsd-pkg` by hand
- [x] RPMs for Fedora, RHEL 8, 9 and 10 and their rebuilds, and openSUSE: one
      spec, built for each release and architecture in a bare container,
      installed and removed in a fresh one, and attached to the release;
      Fedora COPR and the openSUSE Build Service build it for every release
      they have; `make rpm` by hand
- [x] Alpine packages for every supported release, built with abuild,
      installed and removed there first; `make apk` by hand
- [x] Amazon Linux 2023 from the EL 9 RPM, installed, used and removed there
      by each release, x86_64 and aarch64, after `dnf swap gnupg2-minimal
      gnupg2-full` (its minimal GnuPG has no gpgv)
- [x] A weekly check that restate is built for every supported release of
      each system and for none past its end of life: build-targets.json
      against endoflife.date, the workflows, COPR, the PPA and OBS
      (scripts/os-freshness.py, .github/workflows/os-freshness.yml), as
      SysManage checks its own
- [x] Arch Linux packages, restate and restate-proxy, x86_64, built with
      makepkg on Arch, installed and removed there first, and attached to the
      release; `make arch-pkg` by hand. Pushed to the AUR (package base
      restate) by each release's `aur` job, with the AUR_SSH_KEY secret
- [x] A Homebrew formula in the `bceverly/homebrew-tap` tap -- discontinued
      after 3.5.0.3 (2026-11-30): Homebrew's files are its user's, and
      restate runs as root. In its place, an unsigned macOS installer
      package, one universal binary (arm64 and x86_64) of each program in
      /usr/local/sbin, root's, built on both processors and installed,
      checked and removed on macOS by each release; `make macos-pkg` by hand
- [ ] restate-proxy as a launchd daemon on macOS: the package installs the
      program alone, with no user or service for it
- [ ] FreeBSD port, OpenBSD port, NetBSD pkgsrc
- [ ] Debian itself, as against Ubuntu's PPA. Each
      release now carries .debs for Debian 12 and 13, amd64 and arm64, built,
      linted and installed there (2026-11-13), and restate's own signed apt
      repository on GitHub Pages serves them, a suite for each release,
      installed from before it is published (2026-11-14); Debian's own
      archive, which needs a sponsor, is still to come (the AUR came
      2026-12-16: see above)

## Later

- [ ] A content-addressed store shared between machines, so identical files on
      a fleet are kept once
- [x] What a fleet manager -- SysManage among them -- needs to drive restate
      (2.0, above); the scheduling, a fleet view of drift and bare-metal
      recovery from a boot image are the fleet manager's to build on it
- [ ] Keyed chunk ids, so that a store shared between machines tells no one
      sharing it what another holds -- for the shared store above
