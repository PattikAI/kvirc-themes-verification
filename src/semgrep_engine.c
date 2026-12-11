#define _POSIX_C_SOURCE 200809L

#include "kvscanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KV_LINE_MAX 4096
#define KV_SNIP_MAX 200
#define KV_TAINT_MAX 64
#define KV_RULE_MAX 128

#define T_TEXT  (1u << KV_FILE_TEXT)
#define T_KVS   (1u << KV_FILE_KVS)
#define T_KVC   (1u << KV_FILE_KVC)
#define T_PY    (1u << KV_FILE_PY)
#define T_SH    (1u << KV_FILE_SH)
#define T_BAT   (1u << KV_FILE_BAT)
#define T_ALL   0xffu

typedef struct {
    unsigned types;
    kv_severity_t severity;
    const char *rule_id;
    const char *desc;
    const char *pat;
} kv_rule_t;

static kv_rule_t rules[KV_RULE_MAX];
static int nrules;

static char *taint[KV_TAINT_MAX];
static int taint_n;

static void rule_add(unsigned types, kv_severity_t sev,
                     const char *rule_id, const char *desc, const char *pat)
{
    kv_rule_t *r;
    if (nrules >= KV_RULE_MAX)
        return;
    r = &rules[nrules++];
    r->types = types;
    r->severity = sev;
    r->rule_id = rule_id;
    r->desc = desc;
    r->pat = pat;
}

static void kv_snip(const char *line, char *out, size_t size) {
    size_t len = strlen(line);
    while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        len--;
    if (len > size - 1) len = size - 1;
    memcpy(out, line, len);
    out[len] = '\0';
}

static int taint_has(const char *name) {
    int i;
    for (i = 0; i < taint_n; i++)
        if (!strcmp(taint[i], name)) return 1;
    return 0;
}

static void taint_add(const char *name) {
    if (taint_n >= KV_TAINT_MAX || taint_has(name)) return;
    taint[taint_n++] = strdup(name);
}

static int is_ident_char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '%';
}

static void scan_line(kv_report_t *report, const char *path, kv_filetype_t type,
                      const char *line, int lineno)
{
    kv_rule_t *r;
    char snip[KV_SNIP_MAX];
    int i;
    int dangerous = strstr(line, "system(") || strstr(line, "exec(") ||
                    strstr(line, "shell(") || strstr(line, "popen(") ||
                    strstr(line, "eval(");

    if (dangerous) {
        char var[128];
        const char *p = line;
        while (*p) {
            if (is_ident_char(*p)) {
                const char *start = p;
                while (is_ident_char(*p)) p++;
                if ((size_t)(p - start) < sizeof(var)) {
                    memcpy(var, start, p - start);
                    var[p - start] = '\0';
                    taint_add(var);
                }
            } else {
                p++;
            }
        }
    }

    kv_snip(line, snip, sizeof(snip));
    for (i = 0; i < nrules; i++) {
        r = &rules[i];
        if (!(r->types & (1u << type))) continue;
        if (!strstr(line, r->pat)) continue;
        if (dangerous) {
            char var[128];
            const char *np = line;
            while (*np) {
                if (is_ident_char(*np)) {
                    const char *start = np;
                    while (is_ident_char(*np)) np++;
                    if ((size_t)(np - start) < sizeof(var)) {
                        memcpy(var, start, np - start);
                        var[np - start] = '\0';
                        if (taint_has(var)) {
                            kv_report_add_finding(report, path, "kv.taint",
                                "tainted argument passed to dangerous call", KV_SEV_HIGH,
                                                lineno, snip);
                        }
                    }
                } else {
                    np++;
                }
            }
        } else {
            kv_report_add_finding(report, path, r->rule_id, r->desc,
                r->severity, lineno, snip);
        }
    }
}

int kv_semgrep_init(void)
{
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.system-call",
        "system() call in KVS theme script", "system(");
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.exec-call",
        "exec() call in KVS theme script", "exec(");
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.shell-call",
        "shell() call in KVS theme script", "shell(");
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.popen-call",
        "popen() call in KVS theme script", "popen(");
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.rmdir-traversal",
        "file.rmdir() path traversal", "rmdir");
    rule_add(T_KVS | T_KVC, KV_SEV_HIGH, "kvi.remove-traversal",
        "file.remove() path traversal", "remove");

    rule_add(T_PY, KV_SEV_HIGH, "py.os-system",
        "os.system() call", "os.system(");
    rule_add(T_PY, KV_SEV_HIGH, "py.subprocess",
        "subprocess call", "subprocess.");
    rule_add(T_PY, KV_SEV_HIGH, "py.eval", "eval() call", "eval(");
    rule_add(T_PY, KV_SEV_HIGH, "py.exec", "exec() call", "exec(");

    rule_add(T_SH, KV_SEV_MEDIUM, "sh.curl", "curl download", "curl ");
    rule_add(T_SH, KV_SEV_MEDIUM, "sh.wget", "wget download", "wget ");
    rule_add(T_SH, KV_SEV_MEDIUM, "sh.nc", "netcat connection", "nc ");
    rule_add(T_SH, KV_SEV_HIGH, "sh.bash-c", "bash -c execution", "bash -c");

    rule_add(T_BAT, KV_SEV_HIGH, "bat.powershell", "powershell execution", "powershell ");
    rule_add(T_BAT, KV_SEV_HIGH, "bat.cmd-c", "cmd /c execution", "cmd /c");

    rule_add(T_ALL, KV_SEV_LOW, "net.http", "http:// URL", "http://");
    rule_add(T_ALL, KV_SEV_INFO, "net.https", "https:// URL", "https://");
    rule_add(T_ALL, KV_SEV_LOW, "net.ftp", "ftp:// URL", "ftp://");

    rule_add(T_ALL, KV_SEV_MEDIUM, "obf.base64", "base64-encoded string", "base64");
    rule_add(T_ALL, KV_SEV_MEDIUM, "obf.hex", "hex-encoded \\x sequence", "\\x");

    return 0;
}

void kv_semgrep_cleanup(void)
{
    int i;
    for (i = 0; i < taint_n; i++)
        free(taint[i]);
    nrules = 0;
    taint_n = 0;
}

int kv_semgrep_scan_file(const char *path, kv_filetype_t type, kv_report_t *report)
{
    FILE *f;
    char line[KV_LINE_MAX];
    int lineno = 0;

    f = fopen(path, "r");
    if (!f)
        return -1;
    taint_n = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        scan_line(report, path, type, line, lineno);
    }
    fclose(f);
    return 0;
}

kv_engine_t semgrep_engine = {
    kv_semgrep_init,
    kv_semgrep_scan_file,
    kv_semgrep_cleanup
};
