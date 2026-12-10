<!--
Copyright (c) 2026 Bryan C. Everly
SPDX-License-Identifier: BSD-2-Clause
-->

# Security Policy

## The threat model

`restate` is a system administration tool: a capture worth having reads every
file on the machine, so it runs as root. That shapes what matters.

- **It walks directories other people control.** Every user owns something
  under `/home`, and can change it while a scan is running. A scan must not be
  steerable — by swapping a directory for a symlink mid-walk, by nesting
  directories a million deep, by naming a file with quotes, tabs and newlines —
  into reading somewhere else, crashing, or writing a misleading index.
- **Its output is a map of the whole machine.** An image holds the machine's
  configuration and data and records who owns what. It must not be readable
  by anyone else, and must never be left half-written where a good one was.
- **Its input may come from anywhere.** An image or index read back by `diff`
  or `verify` may have come off a dead machine or a USB stick. Every byte of
  it is untrusted: the JSON parser, the tar reader, the timestamp and base64
  decoders are all memory-safety-critical, and none of them may accept a path
  that points outside the tree it describes.

## What is done about it

| | |
|---|---|
| The walk cannot be redirected | every directory and file is opened relative to its parent's descriptor with `O_NOFOLLOW`, and checked against what was stat'ed a moment earlier; a symlink is recorded, never followed |
| Recursion is bounded | a tree deeper than 1000 levels is reported as incomplete, not walked until the stack runs out |
| Output is private and atomic | images and indexes are created `0600` beside their destination and renamed into place only when complete; a symlink planted at the output path is replaced, not written through |
| Input is distrusted | the JSON parser rejects duplicate keys, fractions, unpaired surrogates and NUL, and limits nesting; the tar reader checks every header checksum and bounds every size before allocating; every path must be clean and absolute — no `..`, no `.`, no empty component |
| Integers never wrap | every number is parsed with an overflow check, and every count-times-size allocation goes through a checked helper |
| No shell, no `PATH` | restate runs eight programs — `gzip`, `pigz` (parallel gzip, where installed), `curl`, `gpgv`, `gpg`, `gpgconf`, `sh` (the script `restore --packages` writes, every name and version in it checked against what its package manager allows and every other word quoted) and `ssh-keygen` (new SSH host keys, for `restore --as`) — all from one file (`src/run.c`), each from a fixed absolute path (`/usr/bin`, then `/usr/local/bin` for all but gzip, then `/bin`; `/bin/sh` first for sh), and only if root owns the program and its directory and nobody else can write them. They start with `posix_spawn`, no shell, and an environment of `PATH`, `LC_ALL` and what that program needs: the proxy variables for curl and sh, the GnuPG home, terminal and display for gpg — a `PATH` or program reachable by another user would otherwise hand that user root |
| Images can be encrypted | an image can hold key files; `capture --encrypt-to KEYFILE` encrypts it to OpenPGP public keys, with gpg as a filter in the same pipe as gzip, and a capture needs no passphrase. The content is staged unencrypted in an unlinked temporary beside the image during the walk; where that matters, write the image to encrypted storage or a tmpfs |
| Downloads are verified, not trusted | restate opens one kind of connection itself: to a repository behind restate-proxy, over HTTPS only (TLS 1.2 or later, the proxy's certificate checked, its key against a pin where one is given), the token only in a request's header and never on a command line or in a file (docs/proxy-guide.md). `restate installer fetch` has curl download over HTTPS only (redirects included, `~/.curlrc` ignored); the vendor's `SHA256SUMS` must carry a signature that gpgv attributes to the vendor key built into restate and pinned by fingerprint, and the image must match it before it is moved into place. `baseline fetch` takes each package only after gpgv has checked its repository's index against the keys the source names, the `Packages` list matches the index's SHA-256 and the `.deb` the list's; fetching an image's packages needs the image signed by a `--trusted-key`, and `restore --packages` installs from the cache only if it is root's alone. A login apt has for a repository (Ubuntu Pro's) goes to curl only for a host the sources reach over HTTPS and never over HTTP, in a 0600 file in a 0700 directory removed when the fetch ends |
| Jobs cannot run anything | `restate run JOBFILE` reads a file that has to be a regular file, not a symlink, root's (or the running user's) and writable by no one else, in a directory held to the same; every key is one restate knows, typed (booleans, counts, absolute paths with no `.` or `..`, plain names), allowed only for the commands it applies to, and none names a program -- a hook is a name, found where a hook is found. A command line with anything but how much to say and where refuses the job. The parser is fuzzed |
| Passphrases go on pipes | `--passphrase-fd N` reads the passphrase once, holds it in memory only for the run (wiped after), and gives each gpg its own pipe with it in -- never an argument, an environment variable or a file |
| Results are private | `--result` and `--progress-file` are written `0600` beside their name and renamed into place; `--report-group` makes them `0640` for one named group, so a monitoring program need not be root to read them |
| Storage need not be trusted with the keys | an encrypted repository's `.sum` files and snapshot pack lists name packs and nothing of what is in them, so the storage can check, prune and copy it without any key; `check --record` keeps what was there where the machine captured cannot reach it, so a repository a compromised machine rewrote is found |
| Repositories can be sealed against a quantum computer | `restate keygen` makes a key whose holder alone opens what is sealed to it: each file's key wrapped with ML-KEM-1024 and X448 together (it holds while either does), the data in AES-256-GCM segments, each authenticated and the last marked as the last, so a file changed, reordered or cut short is refused. OpenSSL's cryptography, never written here. Keys of the two kinds are never mixed on one file, and a repository with such files says so in its marker, so an older restate refuses it rather than misread it |
| The connection to the proxy can be post-quantum | restate-proxy prefers a hybrid ML-KEM key exchange (X25519MLKEM768), logs each connection's key exchange once its client is known, and keeps each client's last for `restate-proxy --tls-clients`; `post_quantum_tls = require` in `/etc/restate/proxy.conf` (root's, writable by no one else, applied as it changes) or `--post-quantum-tls require` refuses classical clients, TLS 1.3 with ML-KEM only, each refusal logged with its reason, so traffic recorded now cannot be decrypted later by breaking the key exchange. restate itself offers X25519MLKEM768 first on every system, Windows and macOS included: it reaches the proxy with its own HTTPS client over the OpenSSL it links, not the system's curl |
| Signatures can be post-quantum | `restate keygen --signing` makes a key whose signatures are an ML-DSA-87 one and an Ed448 one over the same message, good only if both are, over a domain-separated message binding the key and the time to the index's SHA-512. `--sign-with` and `--trusted-key` take it beside OpenPGP keys, and checking it needs no gpgv. OpenSSL's cryptography, never written here. A restate that cannot read it refuses the snapshot as unverified. From 5.4, `--sign-with` given twice signs with an OpenPGP key and a post-quantum one at once (`index.sig`, `index.sig.pq`), so older restates still check the first; each signature present is judged by the trusted keys of its kind, and a bad one is never outvoted by a good one |
| SHA-256, not MD5 | an MD5 collision can be manufactured, so a planted file could compare equal to the original |
| One library, pinned and built in | restate and restate-proxy link OpenSSL and nothing else beyond libc: the 3.5.x LTS release `third_party/openssl.pin` names, built from source checked against its SHA-256 and linked statically, so no system library is loaded. `.github/workflows/third-party.yml` checks daily for a new 3.5.x, accepts it only with a good OpenSSL signature by a key the pin names, opens a pull request, and releases it on its own: at once for a High or Critical fix, after 7 days for a Moderate one, after 30 for the rest. gzip, pigz, curl, gpgv, gpg and sh run as separate processes, outside restate's address space |
| The binary is hardened | PIE, stack protector, `_FORTIFY_SOURCE=3`, stack-clash protection, CET, full RELRO, BIND_NOW, zero-initialized automatic variables — and `make security` checks the *binary*, not the flags |
| Every push runs the sanitizers | AddressSanitizer, UndefinedBehaviorSanitizer, LeakSanitizer and valgrind (with descriptor tracking), over both test suites and a corpus of malformed images, indexes and rules files |
| Every push runs a fuzzer | libFuzzer over every parser -- the JSON, tar, rules, pattern, timestamp and base64 parsers, the job file, and a repository's pack indexes, `.sum` files, pack lists and check records among them -- with round-trip invariants; fifteen minutes on the weekly schedule |
| Every push runs the static analyzers | `gcc -fanalyzer`, cppcheck with the CERT C rules, clang-tidy, the clang static analyzer, flawfinder, semgrep, CodeQL `security-extended`, and gitleaks over the history |
| MITRE's "Lucky 13" | each of the thirteen unforgivable vulnerability classes is tested or ruled out with a reason, by `make lucky13` |

`make security` runs all of that locally except CodeQL and the Scorecard. A
clean local run and a clean CI run mean the same thing, on purpose.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private reporting — **Security → Report a vulnerability** on
https://github.com/bceverly/restate — or email **bryan@theeverlys.com**.

Helpful, in rough order of how much it helps:

1. The input that triggers it: the image, index or rules file, or the shape of
   the directory tree. A fuzzer's raw input — `.fuzz/crash.bin` or a file
   under `.fuzz/findings/` — is exactly what is wanted, however malformed.
2. The command line and the `restate --version` output.
3. What you saw — a sanitizer report, a core dump, a hang, a file read or
   written that should not have been.

An index or image describes the machine it came from. If yours cannot be
shared, a description of the tree that reproduces the problem is enough.

### What to expect

- An acknowledgement within a few days.
- An assessment of whether it is exploitable and how, shared with you.
- A fix and a released version, with credit in the release notes unless you
  would rather not have it.

This is a small tool maintained by one person; there is no bounty and no formal
SLA. What there is, is a reply.

## Supported versions

The most recent release. A fix means a new version rather than a backport.

## Scope

In scope: anything that makes restate crash, hang, allocate without bound,
read or write outside its allocations, follow a link it should not, read or
write outside the tree it was given, leave an image readable by others, or
record something as fact that the filesystem does not say.

Out of scope: the *contents* of the files restate keeps. It records and stores
what is on the machine; deciding whether that content is trustworthy is the
administrator's business.
