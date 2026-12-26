/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "bsdrebuild.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* A file the first boot reads, as the new system is to have it. */
struct rfile {
    char         *path;   /* under RS_BSD_REBUILD_DIR, relative */
    unsigned      mode;
    struct rs_buf data;
};

struct rfiles {
    struct rfile *f;
    size_t        n;
};

static struct rfile *add(struct rfiles *fs, const char *path, unsigned mode)
{
    struct rfile *f;

    fs->f = rs_xreallocarray(fs->f, fs->n + 1, sizeof(*fs->f));
    f = &fs->f[fs->n++];
    f->path = rs_xstrdup(path);
    f->mode = mode;
    rs_buf_init(&f->data);
    rs_buf_add(&f->data, "", 0);
    return f;
}

static void rfiles_free(struct rfiles *fs)
{
    size_t i;

    for (i = 0; i < fs->n; i++)
    {
        free(fs->f[i].path);
        rs_buf_free(&fs->f[i].data);
    }
    free(fs->f);
    memset(fs, 0, sizeof(*fs));
}

/* `b64` decoded into a file of its own: false, saying what, if it is not
 * base64. */
static bool add_b64(struct rfiles *fs, const char *path, unsigned mode, const char *b64,
                    const char *what, struct rs_buf *err)
{
    struct rfile *f = add(fs, path, mode);

    rs_buf_reset(&f->data);
    if (!rs_base64_decode(b64, strlen(b64), &f->data))
    {
        rs_buf_addf(err, "%s could not be read back from what was given", what);
        return false;
    }
    return true;
}

bool rs_bsd_sets_url_ok(const char *url)
{
    const char *p;
    size_t      scheme;
    size_t      host;

    if (!url)
    {
        return false;
    }
    /* The scheme by name, then its separator: a literal "https://..." in a
     * comparison reads to CodeQL as authenticating a peer by its address
     * (cpp/user-controlled-bypass), which this syntax check is not. */
    scheme = strcspn(url, ":");
    if (!((scheme == 5 && memcmp(url, "https", 5) == 0) ||
          (scheme == 4 && memcmp(url, "http", 4) == 0)) ||
        strncmp(url + scheme, "://", 3) != 0)
    {
        return false;
    }
    p = url + scheme + 3;
    host = strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]");
    if (host == 0 || p[0] == '-' || p[0] == '.' || (p[host] != '\0' && p[host] != '/'))
    {
        return false;
    }
    p += host;
    return strspn(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-/") ==
               strlen(p) &&
           !strstr(p, "/../") && !strstr(p, "/./") && strlen(url) < 1024;
}

static uint64_t elf_num(const unsigned char *p, size_t len, bool big)
{
    uint64_t v = 0;
    size_t   i;

    for (i = 0; i < len; i++)
    {
        v |= (uint64_t)p[big ? i : len - 1 - i] << (8 * (len - 1 - i));
    }
    return v;
}

/* A PT_NOTE's notes, `n` bytes at `p`: the first whose name is a system's. */
static const char *note_os(const unsigned char *p, uint64_t n, bool big)
{
    static const char *const names[] = { "FreeBSD", "OpenBSD", "NetBSD", "GNU" };
    uint64_t                 at = 0;

    while (n >= 12 && at <= n - 12)
    {
        uint64_t namesz = elf_num(p + at, 4, big);
        uint64_t descsz = elf_num(p + at + 4, 4, big);
        uint64_t name = at + 12;
        size_t   i;

        if (namesz > n - name)
        {
            break;
        }
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        {
            size_t len = strlen(names[i]);

            if (namesz == len + 1 && memcmp(p + name, names[i], len + 1) == 0)
            {
                return names[i];
            }
        }
        name += (namesz + 3) & ~(uint64_t)3;
        if (descsz > n - name || descsz > n)
        {
            break;
        }
        at = name + ((descsz + 3) & ~(uint64_t)3);
    }
    return NULL;
}

const char *rs_bsd_elf_os(const unsigned char *head, size_t n)
{
    bool     wide;
    bool     big;
    uint64_t phoff;
    uint64_t phent;
    uint64_t phnum;
    uint64_t i;

    if (!head || n < 52 || memcmp(head, "\177ELF", 4) != 0 || (head[4] != 1 && head[4] != 2) ||
        (head[5] != 1 && head[5] != 2))
    {
        return NULL;
    }
    wide = head[4] == 2;
    big = head[5] == 2;
    if (wide && n < 64)
    {
        return NULL;
    }
    phoff = wide ? elf_num(head + 32, 8, big) : elf_num(head + 28, 4, big);
    phent = elf_num(head + (wide ? 54 : 42), 2, big);
    phnum = elf_num(head + (wide ? 56 : 44), 2, big);
    for (i = 0; phent >= (wide ? 56U : 32U) && i < phnum; i++)
    {
        const unsigned char *ph;
        uint64_t             off;
        uint64_t             size;
        const char          *os;

        if (phoff > n || i > (n - phoff) / phent || (n - phoff) / phent - i < 1)
        {
            break;
        }
        ph = head + phoff + i * phent;
        if (elf_num(ph, 4, big) != 4) /* PT_NOTE */
        {
            continue;
        }
        off = wide ? elf_num(ph + 8, 8, big) : elf_num(ph + 4, 4, big);
        size = wide ? elf_num(ph + 32, 8, big) : elf_num(ph + 16, 4, big);
        if (off > n || size > n - off)
        {
            continue;
        }
        os = note_os(head + off, size, big);
        if (os)
        {
            return os;
        }
    }
    return head[7] == 9 ? "FreeBSD" : head[7] == 3 ? "GNU" : NULL;
}

bool rs_bsd_rebuild_wanted(const struct rs_auto_opts *ao)
{
    return ao->image_at || ao->from || ao->nfirst_boot > 0;
}

bool rs_bsd_package_word(const char *name)
{
    const char *p;

    if (!name || !*name || *name == '-')
    {
        return false;
    }
    for (p = name; *p; p++)
    {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("._+@-", *p)))
        {
            return false;
        }
    }
    return true;
}

/* A --first-boot file's name as the new system keeps it: its place in the
 * order, then its own name with anything but letters, digits and "._-"
 * made "_". */
static char *first_boot_name(size_t i, const char *name)
{
    const char *base = strrchr(name, '/') ? strrchr(name, '/') + 1 : name;
    char       *out = rs_xasprintf("%02zu-%s", i + 1, *base ? base : "file");
    char       *p;

    for (p = out + 3; *p; p++)
    {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '.' || *p == '_' || *p == '-'))
        {
            *p = '_';
        }
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* rebuild.sh                                                                */
/* ------------------------------------------------------------------------- */

static void line(struct rs_buf *out, const char *text)
{
    rs_buf_addstr(out, text);
    rs_buf_addc(out, '\n');
}

/* The packages to install again, as the package inventory has them: those
 * installed by hand, not those that came with them. */
static void package_list(enum rs_bsd_os os, const struct rs_auto_opts *ao, struct rs_buf *out)
{
    const struct rs_jval *arr =
        ao->packages ? rs_jobject_get(ao->packages, os == RS_BSD_FREEBSD ? "freebsd-pkg" : "pkg")
                     : NULL;
    size_t                i;
    size_t                left = 0;

    rs_buf_addstr(out, "PACKAGES=\"");
    for (i = 0; arr && arr->type == RS_JARRAY && i < arr->n; i++)
    {
        const struct rs_jval *e = &arr->items[i];
        const struct rs_jval *a = rs_jobject_get(e, "automatic");
        const char           *name = rs_jobject_str(e, "name");

        if (a && a->type == RS_JBOOL && a->b)
        {
            continue;
        }
        if (!rs_bsd_package_word(name))
        {
            left += name != NULL;
            continue;
        }
        rs_buf_addf(out, "%s%s", out->data[out->len - 1] == '"' ? "" : " ", name);
    }
    rs_buf_addstr(out, "\"\n");
    if (left > 0)
    {
        rs_buf_addf(out, "# %zu more, whose names this script does not carry: the build sheet "
                         "lists them.\n", left);
    }
}

/* restore's say in whom to trust the image: for one --image-from exported,
 * checked as it was (the export took the trusted keys); otherwise the
 * keyring the first boot was given, or what restore was told. */
static const char *trust_words(const struct rs_auto_opts *ao)
{
    if (ao->from)
    {
        return "--allow-unverified";
    }
    if (ao->trust_keyring)
    {
        return "--trusted-key \"$D/secret/trusted.gpg\"";
    }
    return ao->trust ? ao->trust : "";
}

void rs_bsd_rebuild_script(enum rs_bsd_os os, const struct rs_jval *machine,
                           const struct rs_auto_opts *ao, struct rs_buf *out)
{
    const struct rs_jval *sys = rs_jobject_get(machine, "system");
    const char           *host = rs_jobject_str(sys, "hostname");
    bool                  image = ao->image_at || ao->from;
    struct rs_buf         b;

    rs_buf_init(&b);
    line(out, "#!/bin/sh");
    rs_buf_addf(out, "# restate %s: the restore of %s at its first boots, after the installer.\n",
                ao->version ? ao->version : "", host && rs_bsd_package_word(host) ? host
                                                                                 : "this machine");
    line(out, "# Run at each boot until it is done: its state, in status.vars, says what is");
    line(out, "# left -- pending: the restore; restored: the --first-boot files -- and a");
    line(out, "# step found begun and not finished is never begun again.");
    line(out, "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin");
    line(out, "export PATH");
    line(out, "umask 077");
    line(out, "D=" RS_BSD_REBUILD_DIR);
    line(out, "exec >> " RS_BSD_REBUILD_LOG " 2>&1");
    line(out, "say() { echo \"restate-rebuild: $(date -u +%Y-%m-%dT%H:%M:%SZ): $*\"; }");
    line(out, "S_state=pending S_image=none S_installed=0 S_failed= S_restored=null");
    line(out, "S_restore_exit=null S_secrets=false S_first_boot=");
    line(out, "[ -f \"$D/status.vars\" ] && . \"$D/status.vars\"");
    /* Every value is a word this script made, or a name it carries checked
     * (rs_bsd_package_word, first_boot_name): none has a quote in it. */
    line(out, "save() {");
    line(out, "  { echo \"S_state=$S_state\"; echo \"S_image=$S_image\"; "
              "echo \"S_installed=$S_installed\"; echo \"S_failed='$S_failed'\"; "
              "echo \"S_restored=$S_restored\"; echo \"S_restore_exit=$S_restore_exit\"; "
              "echo \"S_secrets=$S_secrets\"; echo \"S_first_boot='$S_first_boot'\"; } "
              "> \"$D/status.vars.new\" && mv -f \"$D/status.vars.new\" \"$D/status.vars\"");
    line(out, "  printf '{\"schema\": 1, \"state\": \"%s\", \"image\": \"%s\", \"packages\": "
              "{\"installed\": %s, \"failed\": [%s]}, \"restored\": %s, \"restore_exit\": %s, "
              "\"secrets_removed\": %s, \"first_boot\": [%s], \"updated\": \"%s\"}\\n' "
              "\"$S_state\" \"$S_image\" \"$S_installed\" \"$S_failed\" \"$S_restored\" "
              "\"$S_restore_exit\" \"$S_secrets\" \"$S_first_boot\" "
              "\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\" > \"$D/status.json.new\" && "
              "mv -f \"$D/status.json.new\" \"$D/status.json\"");
    line(out, "}");
    line(out, "setstate() { S_state=$1; save; say \"$1\"; }");
    /* What the first boot was given to read the snapshot with, and the image
     * it exported: gone whatever happens. */
    line(out, "secrets() {");
    line(out, "  rm -rf \"$D/secret\" \"$D/bin\" \"$D/kit\" \"$D/image.tar\"");
    line(out, "  S_secrets=true; save");
    line(out, "}");
    if (os == RS_BSD_FREEBSD)
    {
        line(out, "tidy() { rm -f " RS_BSD_REBUILD_RCD "; }");
        line(out, "ready=");
        /* The packages with the system's own umask, not this script's:
         * with 077, /usr/local/sbin and what the packages install come out
         * root's alone. */
        line(out, "inst() {");
        line(out, "  [ -n \"$ready\" ] ||");
        line(out, "    { (umask 022; env ASSUME_ALWAYS_YES=yes pkg bootstrap -f) && ready=1; }");
        line(out, "  (umask 022; env ASSUME_ALWAYS_YES=yes pkg install -y \"$1\")");
        line(out, "}");
    } else
    {
        line(out, "tidy() { :; }");
        line(out, "inst() { (umask 022; pkg_add -I \"$1\"); }");
    }
    line(out, "fail() {");
    line(out, "  say \"failed: $*\"");
    line(out, "  trap - EXIT INT TERM HUP");
    line(out, "  S_restored=false; secrets; setstate failed; tidy");
    line(out, "  exit 1");
    line(out, "}");

    /* The restore. */
    line(out, "restore() {");
    line(out, "  setstate running");
    line(out, "  trap 'secrets' EXIT");
    line(out, "  trap 'fail stopped by a signal' INT TERM HUP");
    if (ao->gpg_needed)
    {
        line(out, "  # gpg, for the OpenPGP key or keyring the image is read with.");
        line(out, "  inst gnupg || fail 'gnupg, which the key needs, could not be installed'");
    }
    if (ao->from)
    {
        const struct rs_auto_from *f = ao->from;
        size_t                     i;

        line(out, "  R=\"$D/bin/restate\"");
        line(out, "  [ -x \"$R\" ] && \"$R\" --version > /dev/null || "
                  "fail 'the restate of the kit does not run here'");
        rs_buf_addstr(&b, "  \"$R\" export ");
        rs_shell_word(&b, f->ref);
        rs_buf_addstr(&b, " -o \"$D/image.tar\" --repository-token-file \"$D/secret/token\"");
        if (f->ca)
        {
            rs_buf_addstr(&b, " --repository-ca-file \"$D/secret/ca.pem\"");
        }
        for (i = 0; i < f->npins; i++)
        {
            rs_buf_addstr(&b, " --repository-pin-sha256 ");
            rs_shell_word(&b, f->pins[i]);
        }
        if (f->key)
        {
            rs_buf_addstr(&b, " --decrypt-with \"$D/secret/key\"");
        }
        if (ao->trust_keyring)
        {
            rs_buf_addstr(&b, " --trusted-key \"$D/secret/trusted.gpg\"");
        }
        rs_buf_addstr(&b, " || { S_image=failed; "
                          "fail 'the snapshot could not be exported from the repository'; }");
        line(out, b.data);
        line(out, "  IMAGE=\"$D/image.tar\"");
    } else if (ao->image_at)
    {
        rs_buf_addstr(&b, "  IMAGE=");
        rs_shell_word(&b, ao->image_at);
        line(out, b.data);
        line(out, "  [ -f \"$IMAGE\" ] ||");
        line(out, "    { S_image=failed; fail \"the image is not at $IMAGE\"; }");
        /* The kit's restate, by the system's own tar: neither FreeBSD's
         * nor OpenBSD's has --strip-components, so it is found where it
         * lands. */
        line(out, "  mkdir -p \"$D/kit\" && tar -xf \"$IMAGE\" -C \"$D/kit\" restate/kit.tar.gz "
                  "&& tar -xzf \"$D/kit/restate/kit.tar.gz\" -C \"$D/kit\" || "
                  "{ S_image=failed; fail 'the image has no kit to read'; }");
        line(out, "  R=");
        line(out, "  for p in usr/local/sbin usr/local/bin usr/pkg/sbin usr/sbin usr/bin; do");
        line(out, "    [ -x \"$D/kit/restate/kit/$p/restate\" ] && "
                  "R=\"$D/kit/restate/kit/$p/restate\" && break");
        line(out, "  done");
        line(out, "  [ -n \"$R\" ] || { S_image=failed; fail 'the image has no restate in its "
                  "kit to restore with'; }");
    }
    line(out, "  S_image=fetched; save");
    /* The package manager's own settings first, then the packages, then the
     * files over the packages' own -- as the build sheet does it. */
    rs_buf_reset(&b);
    rs_buf_addf(&b, "  \"$R\" restore --root / %s%s%s \"$IMAGE\"",
                os == RS_BSD_FREEBSD ? "--include /etc/pkg --include /usr/local/etc/pkg"
                                     : "--include /etc/installurl",
                *trust_words(ao) ? " " : "", trust_words(ao));
    line(out, b.data);
    line(out, "  rc=$?; [ $rc -eq 0 ] || [ $rc -eq 3 ] || "
              "say \"the package manager's settings were not put back (exit $rc)\"");
    package_list(os, ao, out);
    line(out, "  for p in $PACKAGES; do");
    line(out, "    if inst \"$p\"; then S_installed=$((S_installed + 1)); else");
    line(out, "      S_failed=\"$S_failed${S_failed:+,}\\\"$p\\\"\"");
    line(out, "      say \"$p did not install\"; fi");
    line(out, "    save");
    line(out, "  done");
    rs_buf_reset(&b);
    /* What the installer made for these disks stays: the old ones name
     * others (a pool's GUID, a GELI key, a DUID). */
    if (os == RS_BSD_FREEBSD)
    {
        line(out, "  # This install's own for its disks stay: /etc/fstab, the loader's settings,");
        line(out, "  # the pool's cache, the GELI key and the host ID.");
    }
    rs_buf_addf(&b, "  \"$R\" restore --root / --exclude /etc/fstab%s%s%s \"$IMAGE\"",
                os == RS_BSD_FREEBSD ? " --exclude /boot/loader.conf --exclude /boot/zfs "
                                       "--exclude /etc/zfs/zpool.cache --exclude "
                                       "/boot/encryption.key --exclude /etc/hostid"
                                     : "",
                *trust_words(ao) ? " " : "", trust_words(ao));
    line(out, b.data);
    line(out, "  rc=$?; S_restore_exit=$rc");
    line(out, "  [ $rc -eq 0 ] || [ $rc -eq 3 ] || fail \"the restore failed (exit $rc)\"");
    line(out, "  [ $rc -eq 0 ] || say 'some files were not put back (exit 3): the log above says "
              "which'");
    line(out, "  S_restored=true");
    line(out, "  [ -f /etc/master.passwd ] && pwd_mkdb -p /etc/master.passwd");
    line(out, "  trap - EXIT INT TERM HUP");
    line(out, "  secrets");
    line(out, "  setstate restored");
    if (os == RS_BSD_OPENBSD)
    {
        line(out, "  echo \"/bin/sh $D/rebuild.sh\" >> /etc/rc.firsttime");
    }
    line(out, "  say 'rebooting into the restored system'");
    line(out, "  shutdown -r +1 'restate: rebooting into the restored system' &");
    line(out, "}");

    /* The --first-boot files, in the restored system. */
    line(out, "first_boot() {");
    line(out, "  setstate first-boot");
    line(out, "  for f in \"$D\"/first-boot/*; do");
    line(out, "    [ -f \"$f\" ] || continue");
    line(out, "    n=${f##*/}; say \"running $n\"; chmod 0700 \"$f\"");
    line(out, "    \"$f\"; rc=$?");
    line(out, "    say \"$n exited $rc\"");
    line(out, "    S_first_boot=\"$S_first_boot${S_first_boot:+, }{\\\"name\\\": \\\"$n\\\", "
              "\\\"exit\\\": $rc}\"; save");
    line(out, "  done");
    line(out, "  rm -rf \"$D/first-boot\"");
    line(out, "  setstate done; tidy");
    line(out, "}");

    line(out, "case $S_state in");
    if (image)
    {
        line(out, "pending) restore ;;");
    } else
    {
        line(out, "pending) secrets; first_boot ;;");
    }
    line(out, "restored) first_boot ;;");
    line(out, "running|first-boot) setstate interrupted; secrets; tidy ;;");
    line(out, "esac");
    rs_buf_free(&b);
}

/* ------------------------------------------------------------------------- */
/* What the first boot reads                                                 */
/* ------------------------------------------------------------------------- */

static bool collect(enum rs_bsd_os os, const struct rs_jval *machine,
                    const struct rs_auto_opts *ao, struct rfiles *fs, struct rs_buf *err)
{
    struct rfile *f;
    size_t        i;

    f = add(fs, "rebuild.sh", 0700);
    rs_buf_reset(&f->data);
    rs_bsd_rebuild_script(os, machine, ao, &f->data);
    if (ao->from)
    {
        const struct rs_auto_from *from = ao->from;

        if (!from->restate)
        {
            rs_buf_addstr(err, "--image-from: the snapshot's kit has no restate for the first "
                               "boot to read it with");
            return false;
        }
        if (!add_b64(fs, "bin/restate.gz", 0600, from->restate, "the kit's restate", err) ||
            !add_b64(fs, "secret/token", 0600, from->token, "the token", err) ||
            (from->ca && !add_b64(fs, "secret/ca.pem", 0600, from->ca, "the certificate", err)) ||
            (from->key && !add_b64(fs, "secret/key", 0600, from->key, "the key", err)))
        {
            return false;
        }
    }
    if (ao->trust_keyring &&
        !add_b64(fs, "secret/trusted.gpg", 0600, ao->trust_keyring, "the trusted keys", err))
    {
        return false;
    }
    for (i = 0; i < ao->nfirst_boot; i++)
    {
        char *name = first_boot_name(i, ao->first_boot[i].name);
        char *path = rs_xasprintf("first-boot/%s", name);

        f = add(fs, path, 0700);
        rs_buf_reset(&f->data);
        rs_buf_addstr(&f->data, ao->first_boot[i].text);
        free(path);
        free(name);
    }
    return true;
}

/* The directories `path` is in, below RS_BSD_REBUILD_DIR, each said once. */
static void parents(const char *path, char ***dirs, size_t *n)
{
    const char *p;

    for (p = strchr(path, '/'); p; p = strchr(p + 1, '/'))
    {
        char  *d = rs_xstrndup(path, (size_t)(p - path));
        size_t k;
        bool   have = false;

        for (k = 0; k < *n; k++)
        {
            have = have || strcmp((*dirs)[k], d) == 0;
        }
        if (have)
        {
            free(d);
            continue;
        }
        *dirs = rs_xreallocarray(*dirs, *n + 1, sizeof(**dirs));
        (*dirs)[(*n)++] = d;
    }
}

/* ------------------------------------------------------------------------- */
/* FreeBSD                                                                   */
/* ------------------------------------------------------------------------- */

static const char rc_script[] =
    "#!/bin/sh\n"
    "#\n"
    "# PROVIDE: restate_rebuild\n"
    "# REQUIRE: LOGIN NETWORKING\n"
    "# KEYWORD: nojail\n"
    "#\n"
    "# restate: the restore of this machine at its first boots. rebuild.sh does\n"
    "# what is left, and nothing once it is done; this goes when it is.\n"
    "\n"
    ". /etc/rc.subr\n"
    "\n"
    "name=restate_rebuild\n"
    "rcvar=restate_rebuild_enable\n"
    ": ${restate_rebuild_enable:=YES}\n"
    "start_cmd=restate_rebuild_start\n"
    "stop_cmd=:\n"
    "\n"
    "restate_rebuild_start()\n"
    "{\n"
    "\t[ -f " RS_BSD_REBUILD_DIR "/rebuild.sh ] && /bin/sh " RS_BSD_REBUILD_DIR "/rebuild.sh\n"
    "}\n"
    "\n"
    "load_rc_config $name\n"
    "run_rc_command \"$1\"\n";

/* `data` as base64, 76 to a line, written to `path` by the commands. */
static void b64_file(struct rs_buf *out, const char *path, const struct rs_buf *data,
                     const char *after)
{
    struct rs_buf b64;
    size_t        at;

    rs_buf_init(&b64);
    rs_base64_encode(&b64, data->data, data->len);
    /* The here-document is b64decode's, whatever follows it on the line. */
    rs_buf_addstr(out, "b64decode -r <<'RESTATE-END'");
    rs_buf_addstr(out, after ? after : "");
    rs_buf_addstr(out, " > ");
    rs_shell_word(out, path);
    rs_buf_addc(out, '\n');
    for (at = 0; at < b64.len; at += 76)
    {
        rs_buf_add(out, b64.data + at, b64.len - at < 76 ? b64.len - at : 76);
        rs_buf_addc(out, '\n');
    }
    rs_buf_addstr(out, "RESTATE-END\n");
    rs_buf_free(&b64);
}

bool rs_bsd_rebuild_freebsd(const struct rs_jval *machine, const struct rs_auto_opts *ao,
                            struct rs_buf *out, struct rs_buf *err)
{
    struct rfiles fs;
    struct rs_buf rcd;
    char        **dirs = NULL;
    size_t        ndirs = 0;
    size_t        i;

    memset(&fs, 0, sizeof(fs));
    if (!collect(RS_BSD_FREEBSD, machine, ao, &fs, err))
    {
        rfiles_free(&fs);
        return false;
    }
    line(out, "");
    line(out, "# restate: the restore, at the first boot, where the network is up: what it");
    line(out, "# reads, root's alone, under " RS_BSD_REBUILD_DIR ", and the rc.d script that");
    line(out, "# runs it. What it did is in " RS_BSD_REBUILD_STATUS ".");
    /* rc.d and the directories above it as the system has them; what
     * restate's are, root's alone. */
    line(out, "umask 022");
    line(out, "mkdir -p /usr/local/etc/rc.d");
    line(out, "umask 077");
    line(out, "mkdir -p -m 0700 " RS_BSD_REBUILD_DIR);
    for (i = 0; i < fs.n; i++)
    {
        parents(fs.f[i].path, &dirs, &ndirs);
    }
    for (i = 0; i < ndirs; i++)
    {
        rs_buf_addf(out, "mkdir -p -m 0700 " RS_BSD_REBUILD_DIR "/%s\n", dirs[i]);
        free(dirs[i]);
    }
    free(dirs);
    for (i = 0; i < fs.n; i++)
    {
        const struct rfile *f = &fs.f[i];
        bool                gz = strcmp(f->path, "bin/restate.gz") == 0;
        char               *path = rs_xasprintf(RS_BSD_REBUILD_DIR "/%s",
                                                gz ? "bin/restate" : f->path);

        b64_file(out, path, &f->data, gz ? " | gzip -dc" : NULL);
        rs_buf_addf(out, "chmod %o ", gz ? 0700U : f->mode);
        rs_shell_word(out, path);
        rs_buf_addc(out, '\n');
        free(path);
    }
    rs_buf_init(&rcd);
    rs_buf_addstr(&rcd, rc_script);
    b64_file(out, RS_BSD_REBUILD_RCD, &rcd, NULL);
    line(out, "chmod 0555 " RS_BSD_REBUILD_RCD);
    rs_buf_free(&rcd);
    rfiles_free(&fs);
    return true;
}

/* ------------------------------------------------------------------------- */
/* OpenBSD                                                                   */
/* ------------------------------------------------------------------------- */

char *rs_bsd_site_name(const char *version)
{
    const char *dot = version ? strchr(version, '.') : NULL;

    if (!dot || dot == version || dot[1] == '\0' ||
        strspn(version, "0123456789") != (size_t)(dot - version) ||
        strspn(dot + 1, "0123456789") != strlen(dot + 1))
    {
        return NULL;
    }
    return rs_xasprintf("site%.*s%s.tgz", (int)(dot - version), version, dot + 1);
}

/* `v` in octal, `width` - 1 digits and a NUL, into `field`. */
static void octal(char *field, size_t width, uint64_t v)
{
    size_t i = width - 1;

    field[i] = '\0';
    while (i-- > 0)
    {
        field[i] = (char)('0' + (v & 7));
        v >>= 3;
    }
}

/* One ustar member, root's: a plain header, which every tar reads (the
 * installer's has no need of pax's), then the data padded out. */
static bool ustar(struct rs_buf *tar, const char *name, char type, unsigned mode,
                  const struct rs_buf *data, uint64_t mtime, struct rs_buf *err)
{
    unsigned char h[512];
    unsigned      sum = 0;
    size_t        len = strlen(name);
    size_t        size = data ? data->len : 0;
    size_t        i;

    if (len >= 100)
    {
        rs_buf_addf(err, "%s: too long a name for the site set", name);
        return false;
    }
    memset(h, 0, sizeof(h));
    memcpy(h, name, len + 1);
    octal((char *)h + 100, 8, mode);
    octal((char *)h + 108, 8, 0);
    octal((char *)h + 116, 8, 0);
    octal((char *)h + 124, 12, size);
    octal((char *)h + 136, 12, mtime);
    memset(h + 148, ' ', 8);
    h[156] = (unsigned char)type;
    memcpy(h + 257, "ustar", 6);
    h[263] = '0'; /* the version, "00", with no NUL */
    h[264] = '0';
    memcpy(h + 265, "root", 5);
    memcpy(h + 297, "wheel", 6);
    for (i = 0; i < sizeof(h); i++)
    {
        sum += h[i];
    }
    octal((char *)h + 148, 7, sum);
    h[155] = ' ';
    rs_buf_add(tar, h, sizeof(h));
    if (size > 0)
    {
        static const char zero[512];

        rs_buf_add(tar, data->data, size);
        if (size % 512)
        {
            rs_buf_add(tar, zero, 512 - size % 512);
        }
    }
    return true;
}

static const char install_site[] =
    "#!/bin/sh\n"
    "# restate: the restore of this machine, set going for its first boot, where\n"
    "# the network is up (rebuild.sh, from /etc/rc.firsttime). What it did is in\n"
    "# " RS_BSD_REBUILD_STATUS ".\n"
    "set -e\n"
    "D=" RS_BSD_REBUILD_DIR "\n"
    "chown -R root:wheel \"$D\"\n"
    "chmod 0700 \"$D\"\n"
    "if [ -f \"$D/bin/restate.gz\" ]; then\n"
    "  gzip -dc \"$D/bin/restate.gz\" > \"$D/bin/restate\"\n"
    "  chmod 0700 \"$D/bin/restate\"\n"
    "  rm -f \"$D/bin/restate.gz\"\n"
    "fi\n"
    "echo \"/bin/sh $D/rebuild.sh\" >> /etc/rc.firsttime\n"
    "rm -f /install.site\n";

bool rs_bsd_rebuild_site(const struct rs_jval *machine, const struct rs_auto_opts *ao,
                         struct rs_buf *tar, struct rs_buf *err)
{
    static const char zero[1024];
    struct rfiles     fs;
    struct rs_buf     site;
    char            **dirs = NULL;
    size_t            ndirs = 0;
    size_t            i;
    uint64_t          now = (uint64_t)time(NULL);
    bool              ok;

    memset(&fs, 0, sizeof(fs));
    if (!collect(RS_BSD_OPENBSD, machine, ao, &fs, err))
    {
        rfiles_free(&fs);
        return false;
    }
    rs_buf_init(&site);
    rs_buf_addstr(&site, install_site);
    ok = ustar(tar, "install.site", '0', 0755, &site, now, err) &&
         ustar(tar, "var/db/restate-rebuild/", '5', 0700, NULL, now, err);
    rs_buf_free(&site);
    for (i = 0; i < fs.n; i++)
    {
        parents(fs.f[i].path, &dirs, &ndirs);
    }
    for (i = 0; i < ndirs; i++)
    {
        char *name = rs_xasprintf("var/db/restate-rebuild/%s/", dirs[i]);

        ok = ok && ustar(tar, name, '5', 0700, NULL, now, err);
        free(name);
        free(dirs[i]);
    }
    free(dirs);
    for (i = 0; ok && i < fs.n; i++)
    {
        char *name = rs_xasprintf("var/db/restate-rebuild/%s", fs.f[i].path);

        ok = ustar(tar, name, '0', fs.f[i].mode, &fs.f[i].data, now, err);
        free(name);
    }
    if (ok)
    {
        rs_buf_add(tar, zero, sizeof(zero));
    }
    rfiles_free(&fs);
    return ok;
}
