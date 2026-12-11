#include "kvscanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define KS_MAX_LINE 4096
#define KS_MAX_HEX 4096
#define KS_SNIP_BYTES 48

typedef enum {
    KS_BYTE,
    KS_MD5
} ks_type_t;

typedef struct {
    ks_type_t type;
    int offset;
    int severity;
    size_t len;
    unsigned char *bytes;
    unsigned char *mask;
    char md5[33];
    char rule[160];
    char desc[256];
} ksig_t;

static struct {
    ksig_t *items;
    int count;
    int cap;
} ks_sigs;

static int ks_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int ks_parse_hex(const char *s, unsigned char *bytes, unsigned char *mask, size_t *n) {
    size_t i = 0;
    while (*s) {
        if (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') { s++; continue; }
        if (i >= KS_MAX_HEX) break;
        if (s[0] == '?' && s[1] == '?') {
            bytes[i] = 0; mask[i] = 0; s += 2;
        } else {
            int a = ks_hex(s[0]), b = ks_hex(s[1]);
            if (a < 0 || b < 0) return 0;
            bytes[i] = (unsigned char)((a << 4) | b);
            mask[i] = 0xff;
            s += 2;
        }
        i++;
    }
    *n = i;
    return i > 0;
}

static void ks_grow(void) {
    if (ks_sigs.count < ks_sigs.cap) return;
    ks_sigs.cap = ks_sigs.cap ? ks_sigs.cap * 2 : 128;
    ks_sigs.items = realloc(ks_sigs.items, sizeof(ksig_t) * ks_sigs.cap);
}

static void ks_add_bytesig(const char *rule, const char *desc, int sev, int offset,
                           const unsigned char *bytes, const unsigned char *mask, size_t len) {
    ksig_t *s;
    ks_grow();
    s = &ks_sigs.items[ks_sigs.count++];
    memset(s, 0, sizeof(*s));
    s->type = KS_BYTE;
    s->offset = offset;
    s->severity = sev;
    s->len = len;
    s->bytes = malloc(len);
    s->mask = malloc(len);
    memcpy(s->bytes, bytes, len);
    memcpy(s->mask, mask, len);
    snprintf(s->rule, sizeof(s->rule), "%s", rule);
    snprintf(s->desc, sizeof(s->desc), "%s", desc);
}

static void ks_add_md5sig(const char *rule, const char *desc, int sev, const char *md5) {
    ksig_t *s;
    size_t i;
    ks_grow();
    s = &ks_sigs.items[ks_sigs.count++];
    memset(s, 0, sizeof(*s));
    s->type = KS_MD5;
    s->severity = sev;
    for (i = 0; md5[i] && i < 32; i++)
        s->md5[i] = (char)tolower((unsigned char)md5[i]);
    s->md5[32] = '\0';
    snprintf(s->rule, sizeof(s->rule), "%s", rule);
    snprintf(s->desc, sizeof(s->desc), "%s", desc);
}

static int ks_split(char *line, char *fld[], int maxfld) {
    int nf = 0;
    char *p = line;
    while (*p && nf < maxfld) {
        fld[nf++] = p;
        while (*p && *p != ':') p++;
        if (*p) { *p = '\0'; p++; }
    }
    return nf;
}

static void ks_load_ndb_ldb(const char *path) {
    FILE *f;
    char line[KS_MAX_LINE];
    unsigned char bytes[KS_MAX_HEX], mask[KS_MAX_HEX];
    f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        char *fld[4];
        size_t n = 0;
        int off = -1;
        if (ks_split(line, fld, 4) < 4) continue;
        if (!ks_parse_hex(fld[3], bytes, mask, &n)) continue;
        if (fld[2][0]) {
            long v = strtol(fld[2], NULL, 10);
            off = v < 0 ? -1 : (int)v;
        }
        ks_add_bytesig(fld[0], fld[0], KV_SEV_MEDIUM, off, bytes, mask, n);
    }
    fclose(f);
}

static void ks_load_cdb(const char *path) {
    FILE *f;
    char line[KS_MAX_LINE];
    char *fld[3];
    size_t i;
    int ok;
    f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        if (ks_split(line, fld, 3) < 2) continue;
        if (strlen(fld[0]) != 32) continue;
        ok = 1;
        for (i = 0; i < 32; i++) {
            if (ks_hex(fld[0][i]) < 0) { ok = 0; break; }
        }
        if (!ok) continue;
        ks_add_md5sig(fld[1][0] ? fld[1] : fld[0], "clamav.md5", KV_SEV_HIGH, fld[0]);
    }
    fclose(f);
}

static void ks_builtins(void) {
    static const unsigned char t1[] = "KVS_THEME_INSTALL_SILENT";
    static const unsigned char t2[] = "eval(\"http";
    static const unsigned char t3[] = "system(";
    static const unsigned char t4[] = ".kvtrojan";
    static const unsigned char t5[] = "KV_InstallBackdoor";
    unsigned char m1[sizeof t1], m2[sizeof t2], m3[sizeof t3], m4[sizeof t4], m5[sizeof t5];
    memset(m1, 0xff, sizeof m1);
    memset(m2, 0xff, sizeof m2);
    memset(m3, 0xff, sizeof m3);
    memset(m4, 0xff, sizeof m4);
    memset(m5, 0xff, sizeof m5);
    ks_add_bytesig("KV.THEME.INSTALLER.SILENT", "silent theme installer", KV_SEV_HIGH, -1, t1, m1, sizeof t1 - 1);
    ks_add_bytesig("KV.KVS.EVAL_REMOTE", "KVS eval of remote URL", KV_SEV_CRITICAL, -1, t2, m2, sizeof t2 - 1);
    ks_add_bytesig("KV.KVS.SYSTEM_CALL", "KVS system() call", KV_SEV_MEDIUM, -1, t3, m3, sizeof t3 - 1);
    ks_add_bytesig("KV.PLUGIN.TROJAN_SECTION", "trojanized plugin section", KV_SEV_HIGH, -1, t4, m4, sizeof t4 - 1);
    ks_add_bytesig("KV.PLUGIN.BACKDOOR_EXPORT", "backdoor plugin export", KV_SEV_CRITICAL, -1, t5, m5, sizeof t5 - 1);
}

static int ks_init(void) {
    ks_load_ndb_ldb("rules/clamav.ndb");
    ks_load_cdb("rules/clamav.cdb");
    ks_load_ndb_ldb("rules/clamav.ldb");
    ks_builtins();
    return 0;
}

typedef struct {
    uint32_t lo, hi;
    uint32_t a, b, c, d;
    unsigned char buf[64];
    size_t buflen;
} md5_ctx_t;

static const uint32_t ks_k[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

static const int ks_r[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static uint32_t ks_rotl(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void ks_md5_transform(uint32_t *st, const unsigned char *block) {
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t m[16];
    uint32_t f, g;
    int i;
    for (i = 0; i < 16; i++)
        m[i] = (uint32_t)block[i * 4] | ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) | ((uint32_t)block[i * 4 + 3] << 24);
    for (i = 0; i < 64; i++) {
        if (i < 16) { f = (b & c) | ((~b) & d); g = (uint32_t)i; }
        else if (i < 32) { f = (b & d) | (c & (~d)); g = (uint32_t)((5 * i + 1) % 16); }
        else if (i < 48) { f = b ^ c ^ d; g = (uint32_t)((3 * i + 5) % 16); }
        else { f = c ^ (b | (~d)); g = (uint32_t)((7 * i) % 16); }
        f = f + a + ks_k[i] + m[g];
        a = d; d = c; c = b;
        b = b + ks_rotl(f, ks_r[i]);
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
}

static void ks_md5_init(md5_ctx_t *c) {
    c->lo = 0; c->hi = 0;
    c->a = 0x67452301; c->b = 0xefcdab89;
    c->c = 0x98badcfe; c->d = 0x10325476;
    c->buflen = 0;
}

static void ks_md5_update(md5_ctx_t *c, const unsigned char *data, size_t len) {
    while (len) {
        uint32_t st[4];
        size_t copy;
        uint32_t add;
        if (c->buflen == 64) {
            st[0] = c->a; st[1] = c->b; st[2] = c->c; st[3] = c->d;
            ks_md5_transform(st, c->buf);
            c->a = st[0]; c->b = st[1]; c->c = st[2]; c->d = st[3];
            c->buflen = 0;
        }
        copy = 64 - c->buflen;
        if (copy > len) copy = len;
        memcpy(c->buf + c->buflen, data, copy);
        c->buflen += copy;
        data += copy;
        len -= copy;
        add = (uint32_t)(copy * 8);
        c->lo += add;
        if (c->lo < add) c->hi++;
    }
}

static void ks_md5_final(md5_ctx_t *c, unsigned char digest[16]) {
    uint32_t st[4];
    int i;
    c->buf[c->buflen++] = 0x80;
    if (c->buflen > 56) {
        while (c->buflen < 64) c->buf[c->buflen++] = 0;
        st[0] = c->a; st[1] = c->b; st[2] = c->c; st[3] = c->d;
        ks_md5_transform(st, c->buf);
        c->a = st[0]; c->b = st[1]; c->c = st[2]; c->d = st[3];
        c->buflen = 0;
    }
    while (c->buflen < 56) c->buf[c->buflen++] = 0;
    c->buf[56] = (unsigned char)(c->lo & 0xff);
    c->buf[57] = (unsigned char)((c->lo >> 8) & 0xff);
    c->buf[58] = (unsigned char)((c->lo >> 16) & 0xff);
    c->buf[59] = (unsigned char)((c->lo >> 24) & 0xff);
    c->buf[60] = (unsigned char)(c->hi & 0xff);
    c->buf[61] = (unsigned char)((c->hi >> 8) & 0xff);
    c->buf[62] = (unsigned char)((c->hi >> 16) & 0xff);
    c->buf[63] = (unsigned char)((c->hi >> 24) & 0xff);
    st[0] = c->a; st[1] = c->b; st[2] = c->c; st[3] = c->d;
    ks_md5_transform(st, c->buf);
    c->a = st[0]; c->b = st[1]; c->c = st[2]; c->d = st[3];
    for (i = 0; i < 4; i++) {
        digest[i * 4] = (unsigned char)(st[i] & 0xff);
        digest[i * 4 + 1] = (unsigned char)((st[i] >> 8) & 0xff);
        digest[i * 4 + 2] = (unsigned char)((st[i] >> 16) & 0xff);
        digest[i * 4 + 3] = (unsigned char)((st[i] >> 24) & 0xff);
    }
}

static void ks_hexdigest(const unsigned char digest[16], char out[33]) {
    static const char *hex = "0123456789abcdef";
    int i;
    for (i = 0; i < 16; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0xf];
    }
    out[32] = '\0';
}

static int ks_md5_file(const char *path, char out[33]) {
    FILE *f = fopen(path, "rb");
    md5_ctx_t c;
    unsigned char digest[16];
    char tmp[33];
    unsigned char buf[4096];
    size_t n;
    if (!f) return -1;
    ks_md5_init(&c);
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        ks_md5_update(&c, buf, n);
    fclose(f);
    ks_md5_final(&c, digest);
    ks_hexdigest(digest, tmp);
    snprintf(out, 33, "%s", tmp);
    return 0;
}

static long ks_match(const unsigned char *data, size_t dlen, const ksig_t *s) {
    size_t start, end, i, j;
    if (dlen < s->len) return -1;
    if (s->offset >= 0) {
        if (dlen < (size_t)s->offset + s->len) return -1;
        start = (size_t)s->offset;
        end = start;
    } else {
        start = 0;
        end = dlen - s->len;
    }
    for (i = start; i <= end; i++) {
        for (j = 0; j < s->len; j++)
            if ((data[i + j] & s->mask[j]) != s->bytes[j]) break;
        if (j == s->len) return (long)i;
    }
    return -1;
}

static void ks_hexsnip(const unsigned char *p, size_t n, char *out, size_t outsz) {
    size_t i, j = 0;
    for (i = 0; i < n && j + 2 < outsz; i++)
        j += sprintf(out + j, "%02x", p[i]);
    out[j] = '\0';
}

static void ks_scan_bytes(const unsigned char *data, size_t dlen,
                          const char *path, kv_report_t *report) {
    int i;
    for (i = 0; i < ks_sigs.count; i++) {
        ksig_t *s = &ks_sigs.items[i];
        long off;
        char snip[128];
        if (s->type != KS_BYTE) continue;
        off = ks_match(data, dlen, s);
        if (off < 0) continue;
        ks_hexsnip(data + off, s->len > KS_SNIP_BYTES ? KS_SNIP_BYTES : s->len, snip, sizeof snip);
        kv_report_add_finding(report, path, s->rule, s->desc, s->severity, 0, snip);
    }
}

static int ks_scan_file(const char *path, kv_filetype_t type, kv_report_t *report) {
    FILE *f;
    long sz;
    unsigned char *data;
    size_t nread;
    char md5[33];
    int i;
    (void)type;
    f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return -1; }
    data = malloc((size_t)sz ? (size_t)sz : 1);
    if (!data) { fclose(f); return -1; }
    nread = fread(data, 1, (size_t)sz, f);
    fclose(f);
    ks_scan_bytes(data, nread, path, report);
    if (!ks_md5_file(path, md5)) {
        for (i = 0; i < ks_sigs.count; i++) {
            ksig_t *s = &ks_sigs.items[i];
            if (s->type != KS_MD5) continue;
#if defined(_WIN32)
            if (_stricmp(md5, s->md5) == 0)
#else
            if (strcasecmp(md5, s->md5) == 0)
#endif
                kv_report_add_finding(report, path, s->rule, s->desc, s->severity, 0, md5);
        }
    }
    free(data);
    return 0;
}

static void ks_cleanup(void) {
    int i;
    for (i = 0; i < ks_sigs.count; i++) {
        free(ks_sigs.items[i].bytes);
        free(ks_sigs.items[i].mask);
    }
    free(ks_sigs.items);
    ks_sigs.items = NULL;
    ks_sigs.count = 0;
    ks_sigs.cap = 0;
}

kv_engine_t clamav_engine = {
    ks_init,
    ks_scan_file,
    ks_cleanup
};
