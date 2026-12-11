#ifndef KVSCANNER_H
#define KVSCANNER_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    KV_SEV_INFO,
    KV_SEV_LOW,
    KV_SEV_MEDIUM,
    KV_SEV_HIGH,
    KV_SEV_CRITICAL
} kv_severity_t;

typedef enum {
    KV_FILE_UNKNOWN,
    KV_FILE_TEXT,
    KV_FILE_KVS,
    KV_FILE_KVC,
    KV_FILE_PNG,
    KV_FILE_SO,
    KV_FILE_DLL,
    KV_FILE_DYLIB,
    KV_FILE_PY,
    KV_FILE_SH,
    KV_FILE_BAT,
    KV_FILE_EXE,
    KV_FILE_ELF,
    KV_FILE_PE
} kv_filetype_t;

typedef struct {
    char *path;
    char *sha256;
    size_t size;
    kv_filetype_t type;
} kv_file_t;

typedef struct {
    char *file;
    char *rule_id;
    char *description;
    kv_severity_t severity;
    int line;
    char *snippet;
} kv_finding_t;

typedef struct {
    char *theme;
    char *path;
    int file_count;
    kv_file_t *files;
    int file_cap;
    int finding_count;
    kv_finding_t *findings;
    kv_severity_t risk;
} kv_report_t;

typedef struct {
    int (*init)(void);
    int (*scan_file)(const char *path, kv_filetype_t type, kv_report_t *report);
    void (*cleanup)(void);
} kv_engine_t;

int kv_engine_register(kv_engine_t *engine);
void kv_report_init(kv_report_t *report, const char *theme, const char *path);
void kv_report_add_finding(kv_report_t *report, const char *file, const char *rule_id,
                           const char *description, kv_severity_t severity, int line,
                           const char *snippet);
void kv_report_free(kv_report_t *report);
const char *kv_severity_name(kv_severity_t sev);
kv_filetype_t kv_detect_filetype(const char *path);
int kv_sha384_file(const char *path, char out[97]);

#endif
