#define _POSIX_C_SOURCE 200809L

#include <kvscanner.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

#define KVSCANNER_VERSION "1.0.0"

extern kv_engine_t yara_engine;
extern kv_engine_t semgrep_engine;
extern kv_engine_t clamav_engine;
extern kv_engine_t arxiv_engine;

extern int kv_engine_register(kv_engine_t *engine);
extern void kv_report_init(kv_report_t *report, const char *theme, const char *path);
extern void kv_report_add_finding(kv_report_t *report, const char *file, const char *rule_id,
                                  const char *description, kv_severity_t severity, int line,
                                  const char *snippet);
extern void kv_report_free(kv_report_t *report);
extern const char *kv_severity_name(kv_severity_t sev);
extern kv_filetype_t kv_detect_filetype(const char *path);
extern int kv_sha384_file(const char *path, char out[97]);
extern void kv_report_print_text(const kv_report_t *report, FILE *out);
extern void kv_report_print_json(const kv_report_t *report, FILE *out);

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} strlist_t;

static int strlist_push(strlist_t *list, const char *s) {
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 32;
        char **items = realloc(list->items, cap * sizeof *items);
        if (!items) return -1;
        list->items = items;
        list->cap = cap;
    }
    list->items[list->count] = strdup(s);
    if (!list->items[list->count]) return -1;
    list->count++;
    return 0;
}

static void strlist_free(strlist_t *list) {
    for (size_t i = 0; i < list->count; i++) free(list->items[i]);
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

#if defined(_WIN32)
static void walk_dir(const char *dir, strlist_t *list) {
    char pattern[4096];
    snprintf(pattern, sizeof pattern, "%s\\*", dir);
    WIN32_FIND_DATA fd;
    HANDLE h = FindFirstFile(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        char path[4096];
        snprintf(path, sizeof path, "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_dir(path, list);
        } else {
            strlist_push(list, path);
        }
    } while (FindNextFile(h, &fd));
    FindClose(h);
}
#else
static void walk_dir(const char *dir, strlist_t *list) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(path, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            walk_dir(path, list);
        } else if (S_ISREG(st.st_mode)) {
            strlist_push(list, path);
        }
    }
    closedir(d);
}
#endif

static long file_size(const char *path) {
#if defined(_WIN32)
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesEx(path, GetFileExInfoStandard, &fa)) return -1;
    return (long)(((long long)fa.nFileSizeHigh << 32) | (long long)fa.nFileSizeLow);
#else
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long)st.st_size;
#endif
}

static void report_add_file(kv_report_t *report, const char *path) {
    if (report->file_count == report->file_cap) {
        int cap = report->file_cap ? report->file_cap * 2 : 16;
        kv_file_t *files = realloc(report->files, (size_t)cap * sizeof *files);
        if (!files) return;
        report->files = files;
        report->file_cap = cap;
    }
    kv_file_t *f = &report->files[report->file_count++];
    f->path = strdup(path);
    f->sha256 = NULL;
    f->size = 0;
    f->type = kv_detect_filetype(path);
    long sz = file_size(path);
    if (sz >= 0) f->size = (size_t)sz;
    char hash[97];
    if (kv_sha384_file(path, hash) == 0) f->sha256 = strdup(hash);
}

static const char *type_name(kv_filetype_t t) {
    switch (t) {
    case KV_FILE_TEXT: return "text";
    case KV_FILE_KVS: return "kvs";
    case KV_FILE_KVC: return "kvc";
    case KV_FILE_PNG: return "png";
    case KV_FILE_SO: return "so";
    case KV_FILE_DLL: return "dll";
    case KV_FILE_DYLIB: return "dylib";
    case KV_FILE_PY: return "py";
    case KV_FILE_SH: return "sh";
    case KV_FILE_BAT: return "bat";
    case KV_FILE_EXE: return "exe";
    case KV_FILE_ELF: return "elf";
    case KV_FILE_PE: return "pe";
    default: return "unknown";
    }
}

static kv_severity_t report_risk(const kv_report_t *r) {
    kv_severity_t risk = KV_SEV_INFO;
    for (int i = 0; i < r->finding_count; i++) {
        if (r->findings[i].severity > risk) risk = r->findings[i].severity;
    }
    return risk;
}

static void json_escape(FILE *out, const char *s) {
    fputc('"', out);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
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

static int write_json(const kv_report_t *r, const char *out_path) {
    FILE *f = fopen(out_path, "w");
    if (!f) return -1;
    fprintf(f, "{\n");
    fprintf(f, "  \"theme\": ");
    json_escape(f, r->theme ? r->theme : "");
    fprintf(f, ",\n");
    fprintf(f, "  \"path\": ");
    json_escape(f, r->path ? r->path : "");
    fprintf(f, ",\n");
    fprintf(f, "  \"risk\": ");
    json_escape(f, kv_severity_name(r->risk));
    fprintf(f, ",\n");
    fprintf(f, "  \"file_count\": %d,\n", r->file_count);
    fprintf(f, "  \"files\": [\n");
    for (int i = 0; i < r->file_count; i++) {
        const kv_file_t *fi = &r->files[i];
        fprintf(f, "    {\"path\": ");
        json_escape(f, fi->path ? fi->path : "");
        fprintf(f, ", \"sha384\": ");
        json_escape(f, fi->sha256 ? fi->sha256 : "");
        fprintf(f, ", \"size\": %zu, \"type\": %s}", fi->size, type_name(fi->type));
        if (i + 1 < r->file_count) fputc(',', f);
        fputc('\n', f);
    }
    fprintf(f, "  ],\n");
    fprintf(f, "  \"findings\": [\n");
    for (int i = 0; i < r->finding_count; i++) {
        const kv_finding_t *fi = &r->findings[i];
        fprintf(f, "    {\"file\": ");
        json_escape(f, fi->file ? fi->file : "");
        fprintf(f, ", \"rule_id\": ");
        json_escape(f, fi->rule_id ? fi->rule_id : "");
        fprintf(f, ", \"description\": ");
        json_escape(f, fi->description ? fi->description : "");
        fprintf(f, ", \"severity\": ");
        json_escape(f, kv_severity_name(fi->severity));
        fprintf(f, ", \"line\": %d, \"snippet\": ", fi->line);
        json_escape(f, fi->snippet ? fi->snippet : "");
        fprintf(f, "}");
        if (i + 1 < r->finding_count) fputc(',', f);
        fputc('\n', f);
    }
    fprintf(f, "  ]\n");
    fprintf(f, "}\n");
    fclose(f);
    return 0;
}

static void print_report(const kv_report_t *r) {
    printf("kvirc-scanner %s\n", KVSCANNER_VERSION);
    printf("theme: %s\n", r->theme ? r->theme : "-");
    printf("files: %d\n", r->file_count);
    printf("risk: %s\n", kv_severity_name(r->risk));
    if (r->finding_count == 0) {
        printf("clean\n");
        return;
    }
    for (int i = 0; i < r->finding_count; i++) {
        const kv_finding_t *f = &r->findings[i];
        printf("[%s] %s: %s\n", kv_severity_name(f->severity),
               f->rule_id ? f->rule_id : "-", f->description ? f->description : "-");
        printf("  file: %s\n", f->file ? f->file : "-");
        if (f->line > 0) printf("  line: %d\n", f->line);
        if (f->snippet) printf("  snippet: %s\n", f->snippet);
    }
}

static void usage(FILE *out) {
    fprintf(out, "usage: kvirc-scanner [--output <json>] [--quiet] [--version] [--help] <theme-dir> [...]\n");
}

int main(int argc, char **argv) {
    const char *output = NULL;
    int quiet = 0;
    strlist_t dirs = {0};

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--output") == 0) {
            if (i + 1 < argc) output = argv[++i];
            else {
                usage(stderr);
                return 2;
            }
        } else if (strcmp(argv[i], "--quiet") == 0) {
            quiet = 1;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("kvirc-scanner %s\n", KVSCANNER_VERSION);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(stdout);
            return 0;
        } else {
            if (strlist_push(&dirs, argv[i]) != 0) {
                fprintf(stderr, "out of memory\n");
                return 2;
            }
        }
    }

    if (dirs.count == 0) {
        usage(stderr);
        strlist_free(&dirs);
        return 2;
    }

    kv_report_t report;
    kv_report_init(&report, dirs.items[0], dirs.items[0]);

    kv_engine_register(&yara_engine);
    kv_engine_register(&semgrep_engine);
    kv_engine_register(&clamav_engine);
    kv_engine_register(&arxiv_engine);
    yara_engine.init();
    semgrep_engine.init();
    clamav_engine.init();
    arxiv_engine.init();

    for (size_t i = 0; i < dirs.count; i++) {
        strlist_t files = {0};
        walk_dir(dirs.items[i], &files);
        for (size_t j = 0; j < files.count; j++) {
            report_add_file(&report, files.items[j]);
            const kv_file_t *f = &report.files[report.file_count - 1];
            yara_engine.scan_file(f->path, f->type, &report);
            semgrep_engine.scan_file(f->path, f->type, &report);
            clamav_engine.scan_file(f->path, f->type, &report);
            arxiv_engine.scan_file(f->path, f->type, &report);
        }
        strlist_free(&files);
    }

    report.risk = report_risk(&report);

    if (!quiet) print_report(&report);
    if (output && write_json(&report, output) != 0) {
        fprintf(stderr, "cannot write %s\n", output);
    }

    yara_engine.cleanup();
    semgrep_engine.cleanup();
    clamav_engine.cleanup();
    arxiv_engine.cleanup();

    kv_report_free(&report);
    strlist_free(&dirs);

    return report.risk >= KV_SEV_HIGH ? 1 : 0;
}
