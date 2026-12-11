#include "kvscanner.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void kv_report_print_text(const kv_report_t *report, FILE *out);
void kv_report_print_json(const kv_report_t *report, FILE *out);

static char *kv_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

typedef struct {
    uint64_t state[8];
    uint64_t bitlen;
    uint8_t buffer[128];
    size_t buflen;
} kv_sha384_t;

static const uint64_t kv_sha384_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf6b267cULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa972ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static uint64_t kv_rotr64(uint64_t x, uint32_t n) {
    return (x >> n) | (x << (64 - n));
}

static void kv_sha384_init(kv_sha384_t *ctx) {
    ctx->state[0] = 0xcbbb9d5dc1059ed8ULL;
    ctx->state[1] = 0x629a292a367cd507ULL;
    ctx->state[2] = 0x9159015a3070dd17ULL;
    ctx->state[3] = 0x152fecd8f70e5939ULL;
    ctx->state[4] = 0x67332667ffc00b31ULL;
    ctx->state[5] = 0x8eb44a8768581511ULL;
    ctx->state[6] = 0xdb0c2b0d64f98fa7ULL;
    ctx->state[7] = 0x47b5481dbefa4fa4ULL;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void kv_sha384_transform(kv_sha384_t *ctx, const uint8_t block[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    uint64_t t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint64_t)block[i * 8] << 56) | ((uint64_t)block[i * 8 + 1] << 48) |
               ((uint64_t)block[i * 8 + 2] << 40) | ((uint64_t)block[i * 8 + 3] << 32) |
               ((uint64_t)block[i * 8 + 4] << 24) | ((uint64_t)block[i * 8 + 5] << 16) |
               ((uint64_t)block[i * 8 + 6] << 8) | ((uint64_t)block[i * 8 + 7]);
    }
    for (i = 16; i < 80; i++) {
        w[i] = w[i - 16] +
               (kv_rotr64(w[i - 15], 1) ^ kv_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7)) +
               w[i - 7] +
               (kv_rotr64(w[i - 2], 19) ^ kv_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6));
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 80; i++) {
        uint64_t S1 = kv_rotr64(e, 14) ^ kv_rotr64(e, 18) ^ kv_rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        t1 = h + S1 + ch + kv_sha384_k[i] + w[i];
        uint64_t S0 = kv_rotr64(a, 28) ^ kv_rotr64(a, 34) ^ kv_rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void kv_sha384_update(kv_sha384_t *ctx, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t want = sizeof(ctx->buffer) - ctx->buflen;
        size_t take = len < want ? len : want;
        memcpy(ctx->buffer + ctx->buflen, data, take);
        ctx->buflen += take;
        ctx->bitlen += (uint64_t)take * 8;
        data += take;
        len -= take;
        if (ctx->buflen == sizeof(ctx->buffer)) {
            kv_sha384_transform(ctx, ctx->buffer);
            ctx->buflen = 0;
        }
    }
}

static void kv_sha384_final(kv_sha384_t *ctx, uint8_t digest[48]) {
    uint64_t bitlen = ctx->bitlen;
    int i;

    kv_sha384_update(ctx, (const uint8_t *)"\x80", 1);
    while (ctx->buflen != 112) {
        kv_sha384_update(ctx, (const uint8_t *)"\0", 1);
    }
    for (i = 15; i >= 0; i--) {
        ctx->buffer[ctx->buflen++] = (uint8_t)(bitlen >> (i * 8));
    }
    kv_sha384_transform(ctx, ctx->buffer);

    for (i = 0; i < 6; i++) {
        digest[i * 8]     = (uint8_t)(ctx->state[i] >> 56);
        digest[i * 8 + 1] = (uint8_t)(ctx->state[i] >> 48);
        digest[i * 8 + 2] = (uint8_t)(ctx->state[i] >> 40);
        digest[i * 8 + 3] = (uint8_t)(ctx->state[i] >> 32);
        digest[i * 8 + 4] = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 8 + 5] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 8 + 6] = (uint8_t)(ctx->state[i] >> 8);
        digest[i * 8 + 7] = (uint8_t)(ctx->state[i]);
    }
}

int kv_engine_register(kv_engine_t *engine) {
    (void)engine;
    return 0;
}

void kv_report_init(kv_report_t *report, const char *theme, const char *path) {
    memset(report, 0, sizeof(*report));
    report->theme = theme ? kv_strdup(theme) : NULL;
    report->path = path ? kv_strdup(path) : NULL;
    report->risk = KV_SEV_INFO;
}

void kv_report_add_finding(kv_report_t *report, const char *file, const char *rule_id,
                           const char *description, kv_severity_t severity, int line,
                           const char *snippet) {
    kv_finding_t *f;

    report->findings = realloc(report->findings,
                               (size_t)(report->finding_count + 1) * sizeof(kv_finding_t));
    if (!report->findings) return;

    f = &report->findings[report->finding_count];
    f->file = file ? kv_strdup(file) : NULL;
    f->rule_id = rule_id ? kv_strdup(rule_id) : NULL;
    f->description = description ? kv_strdup(description) : NULL;
    f->severity = severity;
    f->line = line;
    f->snippet = snippet ? kv_strdup(snippet) : NULL;
    report->finding_count++;

    if (severity > report->risk) report->risk = severity;
}

void kv_report_free(kv_report_t *report) {
    int i;

    free(report->theme);
    free(report->path);
    for (i = 0; i < report->file_count; i++) {
        free(report->files[i].path);
        free(report->files[i].sha256);
    }
    free(report->files);
    for (i = 0; i < report->finding_count; i++) {
        free(report->findings[i].file);
        free(report->findings[i].rule_id);
        free(report->findings[i].description);
        free(report->findings[i].snippet);
    }
    free(report->findings);
    memset(report, 0, sizeof(*report));
}

const char *kv_severity_name(kv_severity_t sev) {
    switch (sev) {
    case KV_SEV_INFO: return "INFO";
    case KV_SEV_LOW: return "LOW";
    case KV_SEV_MEDIUM: return "MEDIUM";
    case KV_SEV_HIGH: return "HIGH";
    case KV_SEV_CRITICAL: return "CRITICAL";
    default: return "UNKNOWN";
    }
}

kv_filetype_t kv_detect_filetype(const char *path) {
    const char *ext;
    char lower[16];
    size_t n;
    size_t i;
    FILE *f;
    uint8_t head[16];
    size_t rd;

    ext = strrchr(path, '.');
    if (ext && ext[1]) {
        n = strlen(ext + 1);
        if (n < sizeof(lower)) {
            for (i = 0; i < n; i++) {
                lower[i] = (char)tolower((unsigned char)ext[1 + i]);
            }
            lower[n] = '\0';
            if (strcmp(lower, "kvs") == 0) return KV_FILE_KVS;
            if (strcmp(lower, "kvc") == 0) return KV_FILE_KVC;
            if (strcmp(lower, "png") == 0) return KV_FILE_PNG;
            if (strcmp(lower, "so") == 0) return KV_FILE_SO;
            if (strcmp(lower, "dll") == 0) return KV_FILE_DLL;
            if (strcmp(lower, "dylib") == 0) return KV_FILE_DYLIB;
            if (strcmp(lower, "py") == 0) return KV_FILE_PY;
            if (strcmp(lower, "sh") == 0) return KV_FILE_SH;
            if (strcmp(lower, "bat") == 0) return KV_FILE_BAT;
            if (strcmp(lower, "exe") == 0) return KV_FILE_EXE;
        }
    }

    f = fopen(path, "rb");
    if (f) {
        rd = fread(head, 1, sizeof(head), f);
        fclose(f);
        if (rd >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') {
            return KV_FILE_ELF;
        }
        if (rd >= 2 && head[0] == 'M' && head[1] == 'Z') {
            return KV_FILE_PE;
        }
    }
    return KV_FILE_UNKNOWN;
}

int kv_sha384_file(const char *path, char out[97]) {
    FILE *f;
    kv_sha384_t ctx;
    uint8_t buf[4096];
    uint8_t digest[48];
    size_t n;
    int i;

    f = fopen(path, "rb");
    if (!f) return -1;
    kv_sha384_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        kv_sha384_update(&ctx, buf, n);
    }
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    kv_sha384_final(&ctx, digest);
    for (i = 0; i < 48; i++) {
        out[i * 2] = "0123456789abcdef"[digest[i] >> 4];
        out[i * 2 + 1] = "0123456789abcdef"[digest[i] & 0x0f];
    }
    out[96] = '\0';
    return 0;
}

static void kv_json_escape(FILE *out, const char *s) {
    const char *p;

    if (!s) s = "";
    fputc('"', out);
    for (p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
            if (c < 0x20) fprintf(out, "\\u%04x", c);
            else fputc(c, out);
        }
    }
    fputc('"', out);
}

void kv_report_print_text(const kv_report_t *report, FILE *out) {
    int i;

    fprintf(out, "== %s (%s) ==\n", report->theme ? report->theme : "",
            report->path ? report->path : "");
    fprintf(out, "files: %d\n", report->file_count);
    for (i = 0; i < report->finding_count; i++) {
        kv_finding_t *f = &report->findings[i];
        fprintf(out, "[%s] %s @ %s:%d\n", kv_severity_name(f->severity),
                f->rule_id ? f->rule_id : "",
                f->file ? f->file : "", f->line);
        fprintf(out, "    %s\n", f->snippet ? f->snippet : "");
    }
    fprintf(out, "risk: %s\n", kv_severity_name(report->risk));
}

void kv_report_print_json(const kv_report_t *report, FILE *out) {
    int i;

    fprintf(out, "{\n");
    fprintf(out, "  \"theme\": ");
    kv_json_escape(out, report->theme);
    fprintf(out, ",\n");
    fprintf(out, "  \"path\": ");
    kv_json_escape(out, report->path);
    fprintf(out, ",\n");
    fprintf(out, "  \"file_count\": %d,\n", report->file_count);
    fprintf(out, "  \"findings\": [\n");
    for (i = 0; i < report->finding_count; i++) {
        kv_finding_t *f = &report->findings[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"file\": ");
        kv_json_escape(out, f->file);
        fprintf(out, ",\n");
        fprintf(out, "      \"rule_id\": ");
        kv_json_escape(out, f->rule_id);
        fprintf(out, ",\n");
        fprintf(out, "      \"description\": ");
        kv_json_escape(out, f->description);
        fprintf(out, ",\n");
        fprintf(out, "      \"severity\": ");
        kv_json_escape(out, kv_severity_name(f->severity));
        fprintf(out, ",\n");
        fprintf(out, "      \"line\": %d,\n", f->line);
        fprintf(out, "      \"snippet\": ");
        kv_json_escape(out, f->snippet);
        fprintf(out, "\n    }%s\n",
                i + 1 < report->finding_count ? "," : "");
    }
    fprintf(out, "  ],\n");
    fprintf(out, "  \"risk_level\": ");
    kv_json_escape(out, kv_severity_name(report->risk));
    fprintf(out, "\n}\n");
}
