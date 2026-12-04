/*
 * Copyright (c) 2026 Bryan C. Everly
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include "index.h"

#include <stdlib.h>
#include <string.h>

#include "arch.h"
#include "chflags.h"
#include "json.h"

void rs_index_init(struct rs_index *ix)
{
    memset(ix, 0, sizeof(*ix));
}

void rs_entry_free(struct rs_entry *e)
{
    free(e->path);
    free(e->target);
    free(e->user);
    free(e->group);
    free(e->stored);
    free(e->package);
    free(e->acl);
    e->path = e->target = e->user = e->group = e->stored = e->package = e->acl = NULL;
    rs_xattr_free(e->xattrs, e->nxattrs);
    e->xattrs = NULL;
    e->nxattrs = 0;
}

void rs_index_free(struct rs_index *ix)
{
    size_t i;

    for (i = 0; i < ix->count; i++)
    {
        rs_entry_free(&ix->entries[i]);
    }
    free(ix->entries);
    free(ix->root);
    free(ix->os);
    free(ix->host);
    free(ix->created);
    free(ix->version);
    free(ix->content);
    rs_jval_free(&ix->machine);
    rs_jval_free(&ix->packages);
    rs_jval_free(&ix->classification);
    rs_index_init(ix);
}

void rs_index_add(struct rs_index *ix, const struct rs_entry *e)
{
    if (ix->count == ix->cap)
    {
        ix->cap = ix->cap ? ix->cap * 2 : 256;
        ix->entries = rs_xreallocarray(ix->entries, ix->cap, sizeof(*ix->entries));
    }
    ix->entries[ix->count++] = *e;
}

static int compare_entries(const void *a, const void *b)
{
    const struct rs_entry *x = a;
    const struct rs_entry *y = b;

    return strcmp(x->path, y->path);
}

bool rs_index_sort(struct rs_index *ix, struct rs_buf *err)
{
    size_t i;

    if (ix->count > 1)
    {
        qsort(ix->entries, ix->count, sizeof(*ix->entries), compare_entries);
    }
    for (i = 1; i < ix->count; i++)
    {
        if (strcmp(ix->entries[i - 1].path, ix->entries[i].path) == 0)
        {
            struct rs_buf shown;

            rs_buf_init(&shown);
            rs_escape(&shown, ix->entries[i].path);
            rs_buf_addf(err, "%s appears more than once", shown.data);
            rs_buf_free(&shown);
            return false;
        }
    }
    return true;
}

const struct rs_entry *rs_index_find(const struct rs_index *ix, const char *path)
{
    size_t lo = 0;
    size_t hi = ix->count;

    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int    c = strcmp(ix->entries[mid].path, path);

        if (c == 0)
        {
            return &ix->entries[mid];
        }
        if (c < 0)
        {
            lo = mid + 1;
        } else
        {
            hi = mid;
        }
    }
    return NULL;
}

static int child_cmp(const void *a, const void *b)
{
    return strcmp(((const struct rs_child *)a)->name, ((const struct rs_child *)b)->name);
}

struct rs_child *rs_index_children(const struct rs_index *ix, const char *dir, size_t *n)
{
    char            *prefix = strcmp(dir, "/") == 0 ? rs_xstrdup("/") : rs_xasprintf("%s/", dir);
    size_t           plen = strlen(prefix);
    size_t           lo = 0;
    size_t           hi = ix->count;
    struct rs_child *out = NULL;
    size_t           cap = 0;
    size_t           k = 0;
    size_t           i;
    size_t           j;

    /* Everything beneath `dir` sorts together, from the first path at or
     * after "dir/". */
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;

        if (strcmp(ix->entries[mid].path, prefix) < 0)
        {
            lo = mid + 1;
        } else
        {
            hi = mid;
        }
    }
    for (i = lo; i < ix->count && strncmp(ix->entries[i].path, prefix, plen) == 0; i++)
    {
        const struct rs_entry *e = &ix->entries[i];
        const char            *rest = e->path + plen;
        const char            *slash = strchr(rest, '/');
        size_t                 len = slash ? (size_t)(slash - rest) : strlen(rest);

        if (len == 0)
        {
            continue;   /* "/" itself */
        }
        /* What is beneath a name mostly follows it straight away. */
        if (k > 0 && strncmp(out[k - 1].name, rest, len) == 0 && out[k - 1].name[len] == '\0')
        {
            out[k - 1].entry = slash ? out[k - 1].entry : e;
            continue;
        }
        if (k == cap)
        {
            cap = cap ? cap * 2 : 16;
            out = rs_xreallocarray(out, cap, sizeof(*out));
        }
        out[k].name = rs_xstrndup(rest, len);
        out[k].entry = slash ? NULL : e;
        k++;
    }
    free(prefix);
    /* But "a/b" sorts after "a-c", so a name can be had twice: once each,
     * with its entry where it has one. */
    if (k > 1)
    {
        qsort(out, k, sizeof(*out), child_cmp);
    }
    for (i = 0, j = 0; i < k; i++)
    {
        if (j > 0 && strcmp(out[j - 1].name, out[i].name) == 0)
        {
            out[j - 1].entry = out[j - 1].entry ? out[j - 1].entry : out[i].entry;
            free(out[i].name);
            continue;
        }
        out[j++] = out[i];
    }
    *n = j;
    if (j == 0)
    {
        free(out);
        return NULL;
    }
    return out;
}

void rs_index_children_free(struct rs_child *c, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
    {
        free(c[i].name);
    }
    free(c);
}

/* ------------------------------------------------------------------------- */

static const struct {
    char        type;
    const char *name;
} type_names[] = {
    { 'f', "file" },
    { 'd', "directory" },
    { 'l', "symlink" },
    { 'c', "char" },
    { 'b', "block" },
    { 'p', "fifo" },
};

const char *rs_type_name(char type)
{
    size_t i;

    for (i = 0; i < sizeof(type_names) / sizeof(type_names[0]); i++)
    {
        if (type_names[i].type == type)
        {
            return type_names[i].name;
        }
    }
    return "?";
}

bool rs_type_parse(const char *name, char *out)
{
    size_t i;

    for (i = 0; i < sizeof(type_names) / sizeof(type_names[0]); i++)
    {
        if (strcmp(type_names[i].name, name) == 0)
        {
            *out = type_names[i].type;
            return true;
        }
    }
    return false;
}

void rs_escape(struct rs_buf *out, const char *s)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *p;

    for (p = (const unsigned char *)s; *p != '\0'; p++)
    {
        switch (*p)
        {
        case '\\':
            rs_buf_addstr(out, "\\\\");
            break;
        case '\t':
            rs_buf_addstr(out, "\\t");
            break;
        case '\n':
            rs_buf_addstr(out, "\\n");
            break;
        case '\r':
            rs_buf_addstr(out, "\\r");
            break;
        default:
            if (*p < 0x20 || *p == 0x7f)
            {
                char esc[4] = { '\\', 'x', hex[*p >> 4], hex[*p & 0x0f] };

                rs_buf_add(out, esc, sizeof(esc));
            } else
            {
                rs_buf_addc(out, (char)*p);
            }
            break;
        }
    }
    if (!out->data)
    {
        rs_buf_add(out, "", 0);
    }
}

bool rs_path_is_clean(const char *path)
{
    const char *p = path;

    if (*p != '/')
    {
        return false;
    }
    if (p[1] == '\0')
    {
        return true;
    }
    while (*p == '/')
    {
        const char *start = ++p;
        size_t      n;

        while (*p != '\0' && *p != '/')
        {
            p++;
        }
        n = (size_t)(p - start);
        if (n == 0)
        {
            return false;   /* "//" or a trailing "/" */
        }
        if ((n == 1 && start[0] == '.') || (n == 2 && start[0] == '.' && start[1] == '.'))
        {
            return false;
        }
    }
    return *p == '\0';
}

/* ------------------------------------------------------------------------- */
/* Writing                                                                   */
/* ------------------------------------------------------------------------- */

static void put_key(struct rs_buf *b, const char *key, bool *first)
{
    if (!*first)
    {
        rs_buf_addstr(b, ", ");
    }
    *first = false;
    rs_json_put_string(b, key, strlen(key));
    rs_buf_addstr(b, ": ");
}

static void put_str(struct rs_buf *b, const char *key, const char *value, bool *first)
{
    put_key(b, key, first);
    if (value)
    {
        rs_json_put_string(b, value, strlen(value));
    } else
    {
        rs_buf_addstr(b, "null");
    }
}

/* A string that may not be UTF-8: lossy under `key`, exact under key_base64. */
static void put_bytes(struct rs_buf *b, const char *key, const char *value, bool *first)
{
    size_t len = strlen(value);

    if (rs_utf8_valid(value, len))
    {
        put_str(b, key, value, first);
    } else
    {
        char *lossy = rs_utf8_lossy(value, len);
        char *key64 = rs_xasprintf("%s_base64", key);

        put_str(b, key, lossy, first);
        put_key(b, key64, first);
        rs_buf_addc(b, '"');
        rs_base64_encode(b, value, len);
        rs_buf_addc(b, '"');
        free(lossy);
        free(key64);
    }
}

static void put_u64(struct rs_buf *b, const char *key, uint64_t v, bool *first)
{
    put_key(b, key, first);
    rs_buf_addf(b, "%llu", (unsigned long long)v);
}

static void put_time(struct rs_buf *b, const char *key, const struct rs_time *t, bool *first)
{
    if (t->set)
    {
        char s[RS_TIME_STR_MAX];

        rs_time_format(t, s);
        put_str(b, key, s, first);
    } else
    {
        put_str(b, key, NULL, first);
    }
}

static void entry_json(struct rs_buf *b, const struct rs_entry *e)
{
    bool        first = true;
    const char *slash = strrchr(e->path, '/');
    char        mode[8];

    rs_buf_addc(b, '{');
    put_bytes(b, "path", e->path, &first);
    put_bytes(b, "name", (slash && slash[1] != '\0') ? slash + 1 : e->path, &first);
    put_str(b, "type", rs_type_name(e->type), &first);
    /* identity as state that says so: a restate from before the class
     * reads the entry, and restores it, as it always did. */
    put_str(b, "class", rs_class_name(e->cls == RS_CLASS_IDENTITY ? RS_CLASS_STATE : e->cls),
            &first);
    if (e->cls == RS_CLASS_IDENTITY)
    {
        put_key(b, "identity", &first);
        rs_buf_addstr(b, "true");
    }
    (void)snprintf(mode, sizeof(mode), "%04o", (unsigned)e->mode);
    put_str(b, "mode", mode, &first);
    put_u64(b, "uid", e->uid, &first);
    put_str(b, "user", e->user, &first);
    put_u64(b, "gid", e->gid, &first);
    put_str(b, "group", e->group, &first);
    put_u64(b, "size", e->size, &first);
    put_u64(b, "nlink", e->nlink, &first);
    put_u64(b, "device", e->dev, &first);
    put_u64(b, "inode", e->ino, &first);
    if (e->type == 'c' || e->type == 'b')
    {
        put_u64(b, "rdev", e->rdev, &first);
    }
    put_time(b, "atime", &e->atime, &first);
    put_time(b, "mtime", &e->mtime, &first);
    put_time(b, "ctime", &e->ctime, &first);
    put_time(b, "btime", &e->btime, &first);
    put_str(b, "sha256", e->hash_state == RS_HASH_PRESENT ? e->hash : NULL, &first);
    if (e->hash_state == RS_HASH_UNREADABLE)
    {
        put_key(b, "unreadable", &first);
        rs_buf_addstr(b, "true");
    }
    /* A restate before this one reads past it, and takes the file for one
     * with no content: not put back, which is what a restore of it is. */
    if (e->hash_state == RS_HASH_CLOUD)
    {
        put_key(b, "cloud_only", &first);
        rs_buf_addstr(b, "true");
    }
    if (e->type == 'l' && e->target)
    {
        put_bytes(b, "target", e->target, &first);
    }
    if (e->arch)
    {
        put_str(b, "arch", e->arch, &first);
    }
    if (e->stored)
    {
        put_bytes(b, "stored", e->stored, &first);
    }
    if (e->nxattrs > 0)
    {
        size_t i;

        put_key(b, "xattrs", &first);
        rs_buf_addc(b, '[');
        for (i = 0; i < e->nxattrs; i++)
        {
            bool one = true;

            rs_buf_addstr(b, i ? ", {" : "{");
            put_bytes(b, "name", e->xattrs[i].name, &one);
            put_key(b, "value", &one);
            rs_buf_addc(b, '"');
            rs_base64_encode(b, e->xattrs[i].value, e->xattrs[i].len);
            rs_buf_addstr(b, "\"}");
        }
        rs_buf_addc(b, ']');
    }
    if (e->flags)
    {
        struct rs_buf names;

        rs_buf_init(&names);
        rs_chflags_text(e->flags, &names);
        put_str(b, "flags", names.data, &first);
        rs_buf_free(&names);
    }
    if (e->acl)
    {
        put_str(b, "acl", e->acl, &first);   /* UTF-8 always (acl.h) */
    }
    if (e->package)
    {
        put_bytes(b, "package", e->package, &first);
        if (e->modified)
        {
            put_key(b, "modified", &first);
            rs_buf_addstr(b, "true");
        }
    }
    rs_buf_addc(b, '}');
}

bool rs_index_write(const struct rs_index *ix, FILE *out)
{
    struct rs_buf b;
    bool          first = true;
    size_t        i;

    rs_buf_init(&b);
    rs_buf_addstr(&b, "{\n  ");
    put_str(&b, "format", RS_INDEX_FORMAT, &first);
    rs_buf_addstr(&b, ",\n  ");
    first = true;
    put_u64(&b, "version", RS_INDEX_VERSION, &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_str(&b, "restate", ix->version ? ix->version : RESTATE_VERSION, &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_bytes(&b, "root", ix->root ? ix->root : "/", &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_str(&b, "os", ix->os, &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_bytes(&b, "host", ix->host ? ix->host : "unknown", &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_str(&b, "created", ix->created, &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_str(&b, "hash", "sha256", &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_key(&b, "hashed", &first);
    rs_buf_addstr(&b, ix->hashed ? "true" : "false");
    if (ix->records_flags)
    {
        first = true;
        rs_buf_addstr(&b, ",\n  ");
        put_key(&b, "records_flags", &first);
        rs_buf_addstr(&b, "true");
    }
    if (ix->records_acls)
    {
        first = true;
        rs_buf_addstr(&b, ",\n  ");
        put_key(&b, "records_acls", &first);
        rs_buf_addstr(&b, "true");
    }
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_str(&b, "content", ix->content ? ix->content : "none", &first);
    first = true;
    rs_buf_addstr(&b, ",\n  ");
    put_u64(&b, "count", ix->count, &first);
    if (ix->machine.type == RS_JOBJECT)
    {
        rs_buf_addstr(&b, ",\n  \"machine\": ");
        rs_json_write(&b, &ix->machine, 2, 1);
    }
    if (ix->packages.type == RS_JOBJECT)
    {
        rs_buf_addstr(&b, ",\n  \"packages\": ");
        rs_json_write(&b, &ix->packages, 2, 1);
    }
    if (ix->classification.type == RS_JOBJECT)
    {
        rs_buf_addstr(&b, ",\n  \"classification\": ");
        rs_json_write(&b, &ix->classification, 2, 1);
    }
    rs_buf_addstr(&b, ",\n  \"entries\": [");
    (void)fwrite(b.data, 1, b.len, out);

    for (i = 0; i < ix->count; i++)
    {
        rs_buf_reset(&b);
        rs_buf_addstr(&b, i == 0 ? "\n    " : ",\n    ");
        entry_json(&b, &ix->entries[i]);
        (void)fwrite(b.data, 1, b.len, out);
    }
    (void)fputs(ix->count ? "\n  ]\n}\n" : "]\n}\n", out);
    rs_buf_free(&b);
    return fflush(out) == 0 && !ferror(out);
}

char *rs_index_text(const struct rs_index *ix, size_t *len)
{
#ifdef _WIN32
    /* Windows has no open_memstream: written to a file, and read back. */
    FILE  *fp = rs_tmpfile();
    char  *text;
    long   size;
    bool   ok;

    if (!fp)
    {
        return NULL;
    }
    ok = rs_index_write(ix, fp) && fflush(fp) == 0 && (size = ftell(fp)) >= 0 &&
         fseek(fp, 0, SEEK_SET) == 0;
    if (!ok)
    {
        (void)fclose(fp);
        return NULL;
    }
    text = rs_xmalloc((size_t)size + 1);
    ok = fread(text, 1, (size_t)size, fp) == (size_t)size;
    (void)fclose(fp);
    if (!ok)
    {
        free(text);
        return NULL;
    }
    text[size] = '\0';
    *len = (size_t)size;
    return text;
#else
    char *text = NULL;
    FILE *fp = open_memstream(&text, len);
    bool  ok;

    if (!fp)
    {
        return NULL;
    }
    ok = rs_index_write(ix, fp);
    if (fclose(fp) != 0 || !ok)
    {
        free(text);
        return NULL;
    }
    return text;
#endif
}

/* ------------------------------------------------------------------------- */
/* Reading                                                                   */
/* ------------------------------------------------------------------------- */

static char *get_bytes(const struct rs_jval *obj, const char *key, bool *bad);

/* An entry's "xattrs": an array of {"name", "value"}, the value base64. At
 * most as many, and as large, as a file can carry. */
static bool get_xattrs(struct rs_entry *e, const struct rs_jval *v)
{
    enum { MOST = 4096, VALUE_MOST = 64 * 1024 };
    size_t i;

    if (v->type != RS_JARRAY || v->n > MOST || (e->type != 'f' && e->type != 'd'))
    {
        return false;
    }
    for (i = 0; i < v->n; i++)
    {
        const struct rs_jval *item = &v->items[i];
        const struct rs_jval *value = rs_jobject_get(item, "value");
        bool                  bad = false;
        char                 *name;
        struct rs_buf         raw;
        struct rs_xattr      *x;

        if (item->type != RS_JOBJECT || !value || value->type != RS_JSTRING)
        {
            return false;
        }
        name = get_bytes(item, "name", &bad);
        rs_buf_init(&raw);
        if (bad || !name || !rs_base64_decode(value->s, value->slen, &raw) ||
            raw.len > VALUE_MOST)
        {
            free(name);
            rs_buf_free(&raw);
            return false;
        }
        e->xattrs = rs_xreallocarray(e->xattrs, e->nxattrs + 1, sizeof(*e->xattrs));
        x = &e->xattrs[e->nxattrs++];
        x->name = name;
        x->len = raw.len;
        x->value = rs_xmalloc(raw.len ? raw.len : 1);
        if (raw.len)
        {
            memcpy(x->value, raw.data, raw.len);
        }
        rs_buf_free(&raw);
    }
    return true;
}

/* A string member: exactly from key_base64 if present, else from key. NULL
 * with *bad set if either is present and malformed. */
static char *get_bytes(const struct rs_jval *obj, const char *key, bool *bad)
{
    char                 *key64 = rs_xasprintf("%s_base64", key);
    const struct rs_jval *v64 = rs_jobject_get(obj, key64);
    const struct rs_jval *v = rs_jobject_get(obj, key);

    free(key64);
    if (v64)
    {
        struct rs_buf raw;

        rs_buf_init(&raw);
        if (v64->type != RS_JSTRING || !rs_base64_decode(v64->s, v64->slen, &raw) ||
            strlen(raw.data) != raw.len || raw.len == 0)
        {
            rs_buf_free(&raw);
            *bad = true;
            return NULL;
        }
        return rs_buf_detach(&raw);
    }
    if (!v || v->type == RS_JNULL)
    {
        return NULL;
    }
    if (v->type != RS_JSTRING)
    {
        *bad = true;
        return NULL;
    }
    return rs_xstrdup(v->s);
}

static bool get_time(const struct rs_jval *obj, const char *key, struct rs_time *out,
                     bool required)
{
    const struct rs_jval *v = rs_jobject_get(obj, key);

    memset(out, 0, sizeof(*out));
    if (!v || v->type == RS_JNULL)
    {
        return !required;
    }
    return v->type == RS_JSTRING && rs_time_parse(v->s, out);
}

static bool get_u64(const struct rs_jval *obj, const char *key, uint64_t *out, bool required)
{
    const struct rs_jval *v = rs_jobject_get(obj, key);

    *out = 0;
    if (!v)
    {
        return !required;
    }
    return rs_jval_u64(v, out);
}

static bool parse_mode(const char *s, uint32_t *out)
{
    uint32_t v = 0;
    size_t   i;
    size_t   len = strlen(s);

    if (len == 0 || len > 6)
    {
        return false;
    }
    for (i = 0; i < len; i++)
    {
        if (s[i] < '0' || s[i] > '7')
        {
            return false;
        }
        v = v * 8 + (uint32_t)(s[i] - '0');
    }
    if (v > 07777)
    {
        return false;
    }
    *out = v;
    return true;
}

/* Converts one parsed entry object; on failure *why says what was wrong. */
static bool entry_from_json(const struct rs_jval *obj, struct rs_entry *e, const char **why)
{
    const struct rs_jval *v;
    bool                  bad = false;

    memset(e, 0, sizeof(*e));
    if (obj->type != RS_JOBJECT)
    {
        *why = "an entry is not an object";
        return false;
    }
    e->path = get_bytes(obj, "path", &bad);
    if (bad || !e->path)
    {
        *why = "missing or bad \"path\"";
        return false;
    }
    if (!rs_path_is_clean(e->path))
    {
        *why = "the path is not a clean absolute path";
        return false;
    }
    v = rs_jobject_get(obj, "type");
    if (!v || v->type != RS_JSTRING || !rs_type_parse(v->s, &e->type))
    {
        *why = "missing or unknown \"type\"";
        return false;
    }
    v = rs_jobject_get(obj, "class");
    if (!v || v->type != RS_JSTRING || !rs_class_parse(v->s, v->slen, &e->cls))
    {
        *why = "missing or unknown \"class\"";
        return false;
    }
    v = rs_jobject_get(obj, "identity");
    if (e->cls == RS_CLASS_STATE && v && v->type == RS_JBOOL && v->b)
    {
        e->cls = RS_CLASS_IDENTITY;
    }
    v = rs_jobject_get(obj, "mode");
    if (!v || v->type != RS_JSTRING || !parse_mode(v->s, &e->mode))
    {
        *why = "missing or bad \"mode\"";
        return false;
    }
    if (!get_u64(obj, "uid", &e->uid, true) || !get_u64(obj, "gid", &e->gid, true))
    {
        *why = "missing or bad \"uid\" or \"gid\"";
        return false;
    }
    if (!get_u64(obj, "size", &e->size, true) || !get_u64(obj, "nlink", &e->nlink, false) ||
        !get_u64(obj, "device", &e->dev, false) || !get_u64(obj, "inode", &e->ino, false) ||
        !get_u64(obj, "rdev", &e->rdev, false))
    {
        *why = "a bad number";
        return false;
    }
    if (!get_time(obj, "mtime", &e->mtime, true) || !get_time(obj, "atime", &e->atime, false) ||
        !get_time(obj, "ctime", &e->ctime, false) || !get_time(obj, "btime", &e->btime, false))
    {
        *why = "a bad timestamp";
        return false;
    }
    e->user = get_bytes(obj, "user", &bad);
    e->group = get_bytes(obj, "group", &bad);
    e->stored = get_bytes(obj, "stored", &bad);
    e->package = get_bytes(obj, "package", &bad);
    if (bad)
    {
        *why = "a bad \"user\", \"group\", \"stored\" or \"package\"";
        return false;
    }
    v = rs_jobject_get(obj, "modified");
    e->modified = e->package && v && v->type == RS_JBOOL && v->b;
    /* One this restate does not know is as good as none: it names nothing a
     * machine here could be. */
    v = rs_jobject_get(obj, "arch");
    if (e->type == 'f' && v && v->type == RS_JSTRING && rs_arch_find(v->s))
    {
        e->arch = rs_arch_find(v->s)->name;
    }
    v = rs_jobject_get(obj, "xattrs");
    if (v && v->type != RS_JNULL && !get_xattrs(e, v))
    {
        *why = "bad \"xattrs\"";
        return false;
    }
    /* A flag this restate does not know -- a newer system's -- is one it
     * could not set: as good as none. */
    v = rs_jobject_get(obj, "flags");
    if (v && v->type == RS_JSTRING)
    {
        e->flags = rs_chflags_parse(v->s, NULL);
    }
    /* Kept as it is written: one a restore cannot read is one it counts as
     * not set (acl.h). */
    v = rs_jobject_get(obj, "acl");
    if (v && v->type == RS_JSTRING && v->slen > 0)
    {
        e->acl = rs_xstrndup(v->s, v->slen);
    }
    v = rs_jobject_get(obj, "sha256");
    if (v && v->type == RS_JSTRING)
    {
        if (v->slen != RS_SHA256_HEX_LEN || !rs_sha256_valid_hex(v->s))
        {
            *why = "a bad \"sha256\"";
            return false;
        }
        memcpy(e->hash, v->s, RS_SHA256_HEX_SIZE);
        e->hash_state = RS_HASH_PRESENT;
    } else if (v && v->type != RS_JNULL)
    {
        *why = "a bad \"sha256\"";
        return false;
    }
    v = rs_jobject_get(obj, "unreadable");
    if (v && v->type == RS_JBOOL && v->b)
    {
        e->hash_state = RS_HASH_UNREADABLE;
    }
    v = rs_jobject_get(obj, "cloud_only");
    if (v && v->type == RS_JBOOL && v->b)
    {
        if (e->hash_state != RS_HASH_NONE)
        {
            *why = "\"cloud_only\" with a digest or \"unreadable\"";
            return false;
        }
        e->hash_state = RS_HASH_CLOUD;
    }
    if (e->hash_state != RS_HASH_NONE && e->type != 'f')
    {
        *why = "a digest on something that is not a regular file";
        return false;
    }
    if (e->type == 'l')
    {
        e->target = get_bytes(obj, "target", &bad);
        if (bad || !e->target || e->target[0] == '\0')
        {
            *why = "a symlink without a good \"target\"";
            return false;
        }
    }
    return true;
}

/* A top-level string member, which must be one. */
static bool set_string(char **slot, const struct rs_jval *v)
{
    if (v->type == RS_JNULL)
    {
        return true;
    }
    if (v->type != RS_JSTRING)
    {
        return false;
    }
    free(*slot);
    *slot = rs_xstrdup(v->s);
    return true;
}

static bool parse_entries(struct rs_index *ix, struct rs_json_parser *jp,
                          const char *name, struct rs_buf *err)
{
    size_t n = 0;

    if (!rs_json_expect(jp, '['))
    {
        return false;
    }
    if (rs_json_peek(jp, ']'))
    {
        jp->pos++;
        return true;
    }
    for (;;)
    {
        struct rs_jval  obj;
        struct rs_entry e;
        const char     *why = NULL;

        n++;
        if (!rs_json_value(jp, &obj))
        {
            rs_jval_free(&obj);
            return false;
        }
        if (!entry_from_json(&obj, &e, &why))
        {
            rs_entry_free(&e);
            rs_jval_free(&obj);
            rs_buf_addf(err, "%s: entry %zu: %s", name, n, why);
            return false;
        }
        rs_jval_free(&obj);
        rs_index_add(ix, &e);
        if (rs_json_peek(jp, ','))
        {
            jp->pos++;
            continue;
        }
        return rs_json_expect(jp, ']');
    }
}

bool rs_index_parse(struct rs_index *ix, const char *text, size_t len,
                    const char *name, struct rs_buf *err)
{
    struct rs_json_parser jp;
    struct rs_buf         key;
    struct rs_buf         jerr;
    bool                  ok = true;
    bool                  saw_format = false;
    bool                  saw_entries = false;

    rs_buf_init(&key);
    rs_buf_init(&jerr);
    rs_json_init(&jp, text, len, &jerr);
    if (!rs_json_expect(&jp, '{'))
    {
        rs_buf_reset(&jerr);
        rs_buf_addf(err, "%s: not a restate index", name);
        rs_buf_free(&key);
        rs_buf_free(&jerr);
        return false;
    }
    if (rs_json_peek(&jp, '}'))
    {
        jp.pos++;
    } else
    {
        for (;;)
        {
            if (!rs_json_string(&jp, &key) || !rs_json_expect(&jp, ':'))
            {
                ok = false;
                break;
            }
            if (strcmp(key.data, "entries") == 0)
            {
                if (saw_entries)
                {
                    rs_buf_addf(&jerr, "duplicate key");
                    ok = false;
                    break;
                }
                saw_entries = true;
                if (!parse_entries(ix, &jp, name, err))
                {
                    ok = false;
                    break;
                }
            } else if (strcmp(key.data, "machine") == 0)
            {
                rs_jval_free(&ix->machine);
                if (!rs_json_value(&jp, &ix->machine))
                {
                    ok = false;
                    break;
                }
                if (ix->machine.type != RS_JOBJECT)
                {
                    rs_buf_addf(err, "%s: \"machine\" is not an object", name);
                    ok = false;
                    break;
                }
            } else if (strcmp(key.data, "packages") == 0)
            {
                rs_jval_free(&ix->packages);
                if (!rs_json_value(&jp, &ix->packages))
                {
                    ok = false;
                    break;
                }
                if (ix->packages.type != RS_JOBJECT)
                {
                    rs_buf_addf(err, "%s: \"packages\" is not an object", name);
                    ok = false;
                    break;
                }
            } else if (strcmp(key.data, "classification") == 0)
            {
                rs_jval_free(&ix->classification);
                if (!rs_json_value(&jp, &ix->classification))
                {
                    ok = false;
                    break;
                }
                if (ix->classification.type != RS_JOBJECT)
                {
                    rs_buf_addf(err, "%s: \"classification\" is not an object", name);
                    ok = false;
                    break;
                }
            } else
            {
                struct rs_jval v;

                if (!rs_json_value(&jp, &v))
                {
                    rs_jval_free(&v);
                    ok = false;
                    break;
                }
                if (strcmp(key.data, "format") == 0)
                {
                    saw_format = v.type == RS_JSTRING && strcmp(v.s, RS_INDEX_FORMAT) == 0;
                } else if (strcmp(key.data, "version") == 0)
                {
                    uint64_t ver = 0;

                    if (!rs_jval_u64(&v, &ver) || ver != RS_INDEX_VERSION)
                    {
                        rs_buf_addf(err, "%s: index version %llu; this restate reads %d",
                                    name, (unsigned long long)ver, RS_INDEX_VERSION);
                        rs_jval_free(&v);
                        ok = false;
                        break;
                    }
                } else if (strcmp(key.data, "hashed") == 0)
                {
                    ix->hashed = v.type == RS_JBOOL && v.b;
                } else if (strcmp(key.data, "records_flags") == 0)
                {
                    ix->records_flags = v.type == RS_JBOOL && v.b;
                } else if (strcmp(key.data, "records_acls") == 0)
                {
                    ix->records_acls = v.type == RS_JBOOL && v.b;
                } else if ((strcmp(key.data, "root") == 0 && !set_string(&ix->root, &v)) ||
                           (strcmp(key.data, "os") == 0 && !set_string(&ix->os, &v)) ||
                           (strcmp(key.data, "host") == 0 && !set_string(&ix->host, &v)) ||
                           (strcmp(key.data, "created") == 0 && !set_string(&ix->created, &v)) ||
                           (strcmp(key.data, "restate") == 0 && !set_string(&ix->version, &v)) ||
                           (strcmp(key.data, "content") == 0 && !set_string(&ix->content, &v)))
                {
                    rs_buf_addf(err, "%s: \"%s\" is not a string", name, key.data);
                    rs_jval_free(&v);
                    ok = false;
                    break;
                }
                rs_jval_free(&v);
            }
            if (rs_json_peek(&jp, ','))
            {
                jp.pos++;
                continue;
            }
            if (!rs_json_expect(&jp, '}'))
            {
                ok = false;
            }
            break;
        }
    }
    if (ok && !rs_json_at_end(&jp))
    {
        rs_buf_addstr(&jerr, "data after the index");
        ok = false;
    }
    if (ok && !saw_format)
    {
        rs_buf_addf(err, "%s: not a restate index (no \"format\": \"%s\")", name,
                    RS_INDEX_FORMAT);
        ok = false;
    }
    if (ok && !saw_entries)
    {
        rs_buf_addf(err, "%s: no \"entries\"", name);
        ok = false;
    }
    if (!ok && err->len == 0)
    {
        rs_buf_addf(err, "%s: %s", name, jerr.len ? jerr.data : "malformed JSON");
    }
    if (ok)
    {
        struct rs_buf dup;

        rs_buf_init(&dup);
        if (!rs_index_sort(ix, &dup))
        {
            rs_buf_addf(err, "%s: %s", name, dup.data);
            ok = false;
        }
        rs_buf_free(&dup);
    }
    rs_buf_free(&key);
    rs_buf_free(&jerr);
    return ok;
}
