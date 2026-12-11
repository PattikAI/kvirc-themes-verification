# kvirc-themes-verification

C static security scanner for KVIrc extensions (themes, plugins, scripts).

## Build

```
make
```

## Usage

```
./kvirc-scanner --output report.json <theme-dir> [...]
```

Exit code: 0 = clean, 1 = threats detected.

## Detection layers

- YARA-compatible regex engine (PE anomalies, entropy, base64 blobs)
- Semgrep-style pattern matching (system/exec/shell calls, path traversal, URLs)
- ClamAV-compatible signature DB (.ndb/.cdb/.ldb, MD5 hashes)
- Arxiv-hardened rules (supply chain, obfuscation, injection, persistence, exfiltration, AV evasion, n-grams)

## Results — etherea themes (cle@virg0.org)

All six themes scanned clean. No malware detected.

| Theme | Version | Files | Risk |
|-------|---------|-------|------|
| Anger | 0.0.1 | 69 | CLEAN |
| Celebration | 0.6.9 | 352 | CLEAN |
| erotica | 0.6.9 | 71 | CLEAN |
| Pure | 1.0.1 | 69 | CLEAN |
| Time | 3.3.2 | 66 | CLEAN |
| Words_are_Perversion | 1.0.3 | 69 | CLEAN |

See `reports/etherea-scan-report.json` for the machine-readable report.

## Source themes

https://github.com/kvirc/kvirc-themes
