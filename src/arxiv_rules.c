#include "kvscanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define ARXIV_NGRAM 8
#define ARXIV_ENTROPY 7.2
#define ARXIV_MAX_SCAN (1024 * 1024)

typedef struct {
    const char *id;
    const char *desc;
    const char *pat;
    kv_severity_t sev;
} arxiv_rule;

static const arxiv_rule arxiv_supply_chain[] = {
    { "arxiv/supply_chain/dependency-confusion", "dependency confusion: secondary package index configured", "extra-index-url", KV_SEV_MEDIUM },
    { "arxiv/supply_chain/typosquatting", "typosquatting: package install with trusted-host bypass", "trusted-host", KV_SEV_MEDIUM },
};

static const arxiv_rule arxiv_obfuscation[] = {
    { "arxiv/obfuscation/base64-encode", "base64 encoding of hidden payload", "base64.b64encode", KV_SEV_MEDIUM },
    { "arxiv/obfuscation/base64-decode", "base64 decoding of hidden payload", "base64.b64decode", KV_SEV_MEDIUM },
    { "arxiv/obfuscation/charcode", "javascript char code obfuscation", "String.fromCharCode", KV_SEV_MEDIUM },
    { "arxiv/obfuscation/unescape", "javascript escape obfuscation", "unescape(", KV_SEV_MEDIUM },
    { "arxiv/obfuscation/string-concat", "string concatenation hiding payload", "'.join(", KV_SEV_MEDIUM },
};

static const arxiv_rule arxiv_persistence[] = {
    { "arxiv/persistence/autorun", "autorun persistence indicator", "autorun", KV_SEV_HIGH },
    { "arxiv/persistence/run-key", "windows run key persistence", "CurrentVersion\\Run", KV_SEV_HIGH },
    { "arxiv/persistence/startup-folder", "startup folder persistence", "Programs\\Startup", KV_SEV_HIGH },
    { "arxiv/persistence/scheduled-task", "windows scheduled task persistence", "schtasks", KV_SEV_HIGH },
    { "arxiv/persistence/crontab", "linux cron persistence", "crontab", KV_SEV_HIGH },
    { "arxiv/persistence/launch-agent", "macos launch agent persistence", "LaunchAgent", KV_SEV_HIGH },
    { "arxiv/persistence/launch-daemon", "macos launch daemon persistence", "LaunchDaemon", KV_SEV_HIGH },
};

static const arxiv_rule arxiv_exfiltration[] = {
    { "arxiv/exfiltration/socket-send", "network data transfer via socket", "socket.send", KV_SEV_HIGH },
    { "arxiv/exfiltration/wininet", "wininet http session", "InternetOpen", KV_SEV_HIGH },
    { "arxiv/exfiltration/http-request", "winhttp http request", "HttpOpenRequest", KV_SEV_HIGH },
    { "arxiv/exfiltration/dns-tunneling", "dns tunneling indicator", "dnscat", KV_SEV_HIGH },
    { "arxiv/exfiltration/wsasocket", "windows ws2_32 socket", "WSASocket", KV_SEV_HIGH },
};

static const arxiv_rule arxiv_code_injection[] = {
    { "arxiv/code_injection/create-remote-thread", "dll injection: create remote thread", "CreateRemoteThread", KV_SEV_CRITICAL },
    { "arxiv/code_injection/virtual-alloc-ex", "remote process memory allocation", "VirtualAllocEx", KV_SEV_CRITICAL },
    { "arxiv/code_injection/write-process-memory", "remote process memory write", "WriteProcessMemory", KV_SEV_CRITICAL },
    { "arxiv/code_injection/hollowing", "process hollowing indicator", "NtUnmapViewOfSection", KV_SEV_CRITICAL },
    { "arxiv/code_injection/hook", "hook injection indicator", "SetWindowsHookEx", KV_SEV_CRITICAL },
    { "arxiv/code_injection/reflective", "reflective dll loading", "reflective", KV_SEV_CRITICAL },
};

static const arxiv_rule arxiv_dropper[] = {
    { "arxiv/dropper/winexec", "dropped executable execution", "WinExec", KV_SEV_HIGH },
    { "arxiv/dropper/shellexecute", "shell execute dropper", "ShellExecute", KV_SEV_HIGH },
    { "arxiv/dropper/createprocess", "process creation dropper", "CreateProcess", KV_SEV_HIGH },
    { "arxiv/dropper/bitsadmin", "bitsadmin download indicator", "bitsadmin", KV_SEV_HIGH },
    { "arxiv/dropper/certutil", "certutil download indicator", "certutil", KV_SEV_HIGH },
    { "arxiv/dropper/self-extracting", "self-extracting archive dropper", "self-extracting", KV_SEV_HIGH },
};

static const arxiv_rule arxiv_av_evasion[] = {
    { "arxiv/av_evasion/sandbox", "sandbox detection", "sandbox", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/vmware", "vmware anti-vm check", "VMware", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/virtualbox", "virtualbox anti-vm check", "VirtualBox", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/qemu", "qemu anti-vm check", "QEMU", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/isdebuggerpresent", "debugger detection", "IsDebuggerPresent", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/remotedebugger", "remote debugger detection", "CheckRemoteDebuggerPresent", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/timing", "timing-based anti-analysis", "GetTickCount", KV_SEV_MEDIUM },
    { "arxiv/av_evasion/anti-analysis", "anti-analysis indicator", "anti-analysis", KV_SEV_MEDIUM },
};

static const char *arxiv_ngrams[] = {
    "e8ffffffff83c40c",
    "fc4883e4f0e8c000",
    "9090909090909090",
    "cccccccccccccccc",
    "4141414141414141",
    "ebfeebfeebfeebfe",
    "31c050682f2f7368",
    "682f2f7368682f62",
    "56e8ffffffff83c4",
    "deadbeefdeadbeef",
    "cccccccc41414141",
    "31db31c9b003cd80",
};
#define ARXIV_NGRAM_COUNT (sizeof(arxiv_ngrams) / sizeof(arxiv_ngrams[0]))

static const char *arxiv_pe_imports[] = {
    "ws2_32.dll",
    "wsock32.dll",
    "wininet.dll",
    "winhttp.dll",
    "crypt32.dll",
};
#define ARXIV_PE_IMPORT_COUNT (sizeof(arxiv_pe_imports) / sizeof(arxiv_pe_imports[0]))

static uint16_t rd16(const unsigned char *p) {
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const unsigned char *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) {
        v = (v << 8) | p[i];
    }
    return v;
}

static int read_all(const char *path, unsigned char **out, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) {
        fclose(f);
        return -1;
    }
    unsigned char *buf = malloc((size_t)sz ? (size_t)sz : 1);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    *out = buf;
    *len = rd;
    return 0;
}

static size_t find_bytes(const unsigned char *hay, size_t hlen, const unsigned char *ndl, size_t nlen, size_t start) {
    if (nlen == 0 || nlen > hlen) return (size_t)-1;
    for (size_t i = start; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, ndl, nlen) == 0) return i;
    }
    return (size_t)-1;
}

static int line_at(const unsigned char *data, size_t off) {
    int line = 1;
    for (size_t i = 0; i < off; i++) {
        if (data[i] == '\n') line++;
    }
    return line;
}

static void snippet_at(char *out, size_t outsz, const unsigned char *data, size_t len, size_t off) {
    size_t start = off > 16 ? off - 16 : 0;
    size_t end = off + 48 < len ? off + 48 : len;
    size_t j = 0;
    for (size_t i = start; i < end && j + 1 < outsz; i++) {
        unsigned char c = data[i];
        out[j++] = (c >= 32 && c < 127) ? (char)c : '.';
    }
    out[j] = '\0';
}

static double entropy(const unsigned char *d, size_t n) {
    double counts[256] = { 0 };
    for (size_t i = 0; i < n; i++) counts[d[i]]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = counts[i] / (double)n;
            e -= p * log2(p);
        }
    }
    return e;
}

static void scan_rules(kv_report_t *r, const char *path, const arxiv_rule *rules, size_t n,
                       const unsigned char *data, size_t len) {
    for (size_t i = 0; i < n; i++) {
        size_t off = find_bytes(data, len, (const unsigned char *)rules[i].pat, strlen(rules[i].pat), 0);
        if (off == (size_t)-1) continue;
        char snip[128];
        snippet_at(snip, sizeof(snip), data, len, off);
        kv_report_add_finding(r, path, rules[i].id, rules[i].desc, rules[i].sev,
                              line_at(data, off), snip);
    }
}

static void scan_ngrams(kv_report_t *r, const char *path, const unsigned char *data, size_t len) {
    if (len < ARXIV_NGRAM) return;
    char hex[ARXIV_NGRAM * 2 + 1];
    static const char *dig = "0123456789abcdef";
    for (size_t i = 0; i + ARXIV_NGRAM <= len; i++) {
        for (int j = 0; j < ARXIV_NGRAM; j++) {
            hex[j * 2] = dig[data[i + j] >> 4];
            hex[j * 2 + 1] = dig[data[i + j] & 0xf];
        }
        hex[ARXIV_NGRAM * 2] = '\0';
        for (size_t k = 0; k < ARXIV_NGRAM_COUNT; k++) {
            if (strcmp(hex, arxiv_ngrams[k]) == 0) {
                char snip[128];
                snippet_at(snip, sizeof(snip), data, len, i);
                kv_report_add_finding(r, path, "arxiv/ngram/match", "malicious 8-byte n-gram match",
                                      KV_SEV_HIGH, line_at(data, i), snip);
                break;
            }
        }
    }
}

static void scan_pe(kv_report_t *r, const char *path, const unsigned char *d, size_t n) {
    if (n < 0x40) return;
    if (d[0] != 'M' || d[1] != 'Z') return;
    uint32_t lf = rd32(d + 0x3c);
    if (lf > n - 4 || rd32(d + lf) != 0x00004550) {
        char snip[128];
        snippet_at(snip, sizeof(snip), d, n, 0);
        kv_report_add_finding(r, path, "arxiv/pe/bad-signature", "pe signature missing or corrupt",
                              KV_SEV_MEDIUM, 1, snip);
        return;
    }
    uint16_t nsec = rd16(d + lf + 6);
    uint16_t soh = rd16(d + lf + 24);
    size_t soff = (size_t)lf + 24 + (size_t)soh;
    if (nsec == 0 || nsec > 16) {
        char snip[128];
        snippet_at(snip, sizeof(snip), d, n, lf);
        kv_report_add_finding(r, path, "arxiv/pe/section-count", "unusual pe section count",
                              KV_SEV_LOW, 1, snip);
    }
    if (soff + 40ULL * (size_t)nsec <= n) {
        for (uint16_t i = 0; i < nsec; i++) {
            const unsigned char *s = d + soff + 40 * (size_t)i;
            uint32_t ptr = rd32(s + 0x14);
            uint32_t raw = rd32(s + 0x10);
            if (ptr && raw && (size_t)ptr + raw <= n && raw >= 16) {
                double e = entropy(d + ptr, raw);
                if (e > ARXIV_ENTROPY) {
                    char snip[128];
                    snippet_at(snip, sizeof(snip), d, n, ptr);
                    kv_report_add_finding(r, path, "arxiv/pe/section-entropy",
                                          "high section entropy (packed or encrypted code)",
                                          KV_SEV_HIGH, 1, snip);
                }
            }
        }
    }
    for (size_t i = 0; i < ARXIV_PE_IMPORT_COUNT; i++) {
        size_t off = find_bytes(d, n, (const unsigned char *)arxiv_pe_imports[i],
                                strlen(arxiv_pe_imports[i]), 0);
        if (off == (size_t)-1) continue;
        char snip[128];
        snippet_at(snip, sizeof(snip), d, n, off);
        kv_report_add_finding(r, path, "arxiv/pe/unusual-import", "unusual pe import",
                              KV_SEV_MEDIUM, line_at(d, off), snip);
    }
}

static void scan_elf(kv_report_t *r, const char *path, const unsigned char *d, size_t n) {
    if (n < 64) return;
    if (memcmp(d, "\x7f" "ELF", 4) != 0) return;
    int cls = d[4];
    size_t shoff;
    uint16_t shentsize, shnum;
    if (cls == 2) {
        shoff = rd64(d + 0x28);
        shentsize = rd16(d + 0x3a);
        shnum = rd16(d + 0x3c);
    } else {
        shoff = rd32(d + 0x20);
        shentsize = rd16(d + 0x2e);
        shnum = rd16(d + 0x30);
    }
    if (shnum > 64) {
        char snip[128];
        snippet_at(snip, sizeof(snip), d, n, 0);
        kv_report_add_finding(r, path, "arxiv/elf/section-count", "unusual elf section count",
                              KV_SEV_LOW, 1, snip);
    }
    if (rd16(d + 16) == 0) {
        char snip[128];
        snippet_at(snip, sizeof(snip), d, n, 0);
        kv_report_add_finding(r, path, "arxiv/elf/no-type", "elf file with no type (et_none)",
                              KV_SEV_LOW, 1, snip);
    }
    if (shentsize == 0) return;
    for (uint16_t i = 0; i < shnum; i++) {
        size_t se = shoff + (size_t)shentsize * (size_t)i;
        if (se + shentsize > n) break;
        const unsigned char *s = d + se;
        uint64_t off = cls == 2 ? rd64(s + 0x18) : rd32(s + 0x14);
        uint64_t size = cls == 2 ? rd64(s + 0x20) : rd32(s + 0x18);
        if (off && size && (size_t)off + size <= n && size >= 16) {
            double e = entropy(d + off, (size_t)size);
            if (e > ARXIV_ENTROPY) {
                char snip[128];
                snippet_at(snip, sizeof(snip), d, n, (size_t)off);
                kv_report_add_finding(r, path, "arxiv/elf/section-entropy",
                                      "high elf section entropy (packed or encrypted code)",
                                      KV_SEV_HIGH, 1, snip);
            }
        }
    }
}

static void scan_structural(kv_report_t *r, const char *path, kv_filetype_t type,
                            const unsigned char *d, size_t n) {
    int want_pe = type == KV_FILE_PE || type == KV_FILE_DLL || type == KV_FILE_EXE || type == KV_FILE_DYLIB;
    int want_elf = type == KV_FILE_ELF || type == KV_FILE_SO;
    if (want_pe) {
        if (!(n > 1 && d[0] == 'M' && d[1] == 'Z')) {
            char snip[128];
            snippet_at(snip, sizeof(snip), d, n, 0);
            kv_report_add_finding(r, path, "arxiv/structural/mismatched-header",
                                  "pe/dll file without mz header", KV_SEV_MEDIUM, 1, snip);
        } else {
            scan_pe(r, path, d, n);
        }
    }
    if (want_elf) {
        if (!(n > 4 && memcmp(d, "\x7f" "ELF", 4) == 0)) {
            char snip[128];
            snippet_at(snip, sizeof(snip), d, n, 0);
            kv_report_add_finding(r, path, "arxiv/structural/mismatched-header",
                                  "elf file without elf magic", KV_SEV_MEDIUM, 1, snip);
        } else {
            scan_elf(r, path, d, n);
        }
    }
}

static int arxiv_scan_file(const char *path, kv_filetype_t type, kv_report_t *report) {
    unsigned char *data = NULL;
    size_t len = 0;
    if (read_all(path, &data, &len) != 0) return -1;
    int scan_patterns = len <= ARXIV_MAX_SCAN;
    if (scan_patterns) {
    scan_rules(report, path, arxiv_supply_chain, sizeof(arxiv_supply_chain) / sizeof(arxiv_supply_chain[0]), data, len);
    scan_rules(report, path, arxiv_obfuscation, sizeof(arxiv_obfuscation) / sizeof(arxiv_obfuscation[0]), data, len);
    scan_rules(report, path, arxiv_persistence, sizeof(arxiv_persistence) / sizeof(arxiv_persistence[0]), data, len);
    scan_rules(report, path, arxiv_exfiltration, sizeof(arxiv_exfiltration) / sizeof(arxiv_exfiltration[0]), data, len);
    scan_rules(report, path, arxiv_code_injection, sizeof(arxiv_code_injection) / sizeof(arxiv_code_injection[0]), data, len);
    scan_rules(report, path, arxiv_dropper, sizeof(arxiv_dropper) / sizeof(arxiv_dropper[0]), data, len);
    scan_rules(report, path, arxiv_av_evasion, sizeof(arxiv_av_evasion) / sizeof(arxiv_av_evasion[0]), data, len);
    scan_ngrams(report, path, data, len);
    }
    scan_structural(report, path, type, data, len);
    free(data);
    return 0;
}

static int arxiv_init(void) {
    return 0;
}

static void arxiv_cleanup(void) {
}

kv_engine_t arxiv_engine = {
    .init = arxiv_init,
    .scan_file = arxiv_scan_file,
    .cleanup = arxiv_cleanup,
};
