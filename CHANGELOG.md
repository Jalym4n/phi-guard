# Changelog

All notable changes to this project are documented here. Format based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.4.0] - 2026-12-03

### Added
- **phi-guard Sentry** (`pip install "phi-guard[sentry]"`, command `phi-guard-sentry`): network-wide control of AI
  sites and APIs for every device on the network, phones included, through DNS.
  - 154 AI services in 8 categories (chat, APIs, coding, note-takers, media, writing helpers, multi-model sites,
    ways around the sentry), each set to block, watch or allow; wildcard rules for cloud regions.
  - Network groups by address range with their own mode, categories and lists; most specific rule wins.
  - DNS over UDP and TCP with an answer cache, DNS-over-TLS upstreams, CNAME-cloaking checks, Extended DNS
    Errors, open-resolver refusal and per-device rate limits; signals that turn off Firefox DoH and iCloud
    Private Relay on the network.
  - Hash-chained decision log of AI lookups only, pseudonymous devices by default, 90-day retention.
  - HTTPS admin console: overview, activity, policy, groups, site tester, access requests, deploy, integrity.
  - Staff information page (no JavaScript): why AI is blocked, approved tools, check a site, ask for access;
    request reasons are redacted with phi-guard.
  - Exports: RPZ, Windows DNS, Unbound, dnsmasq, adblock, regex, hosts, firewall feeds (with a secret pull URL).
  - Firewall rules for nftables, iptables, MikroTik, OPNsense/pfSense and UniFi.
  - Docker image (unprivileged, read-only, port 53 via a single capability), compose file, systemd unit,
    synthetic demo, benchmark (`eval/RESULTS_SENTRY.md`), guide (`docs/SENTRY.md`), CI container smoke test.
- `phi_guard.audit.entry_hash`, so other writers can produce compatible hash chains.

## [0.3.0] - 2026-11-21

### Added
- **Scanned PDFs and fax images** (`.tif`, `.png`, `.jpg`) are read with Tesseract OCR, offline and in memory.
  PDF pages without a text layer are OCR'd, so a typed cover sheet followed by faxed pages works.
- **Redacted copy of a scan:** the original pages with black boxes over detected details, as an image-only PDF.
- Studio: OCR confidence and page previews on upload, a notice asking users to check names and numbers against
  the scan, "Download redacted scan (PDF)", OCR on/off and English/French settings, OCR status in Settings and
  Help, scan badges in batch results.
- Batch and CLI: scans produce `.txt` plus `*.redacted-scan.pdf`; `summary.csv` gains `read_from_scan` and
  `ocr_confidence`; `--no-ocr`, `--ocr-lang`, and `phi-guard ocr-status`.
- OCR benchmark (`eval/ocr_eval.py`, `eval/RESULTS_OCR.md`): clean scans, standard faxes and bad faxes on the
  test split, with a pixel-accurate check of the black boxes.
- Docker image and Windows release builds include Tesseract; CI installs it.

## [0.2.0] - 2026-11-19

### Added
- Street address detection (`ADDRESS`), custom always/never word lists (`CUSTOM`), optional spaCy NER (`PERSON_NAME_NER`).
- Per-finding confidence and UTF-16 offset helpers for browser highlighting.
- Keep/Remove decisions and manual spans in `Redactor.redact()`; `restore_detailed()` reports unknown tokens.
- `documents.py`: text extraction from .txt / .docx / .pdf with content-type checks; redacted .docx output.
- `output_scan.py`: check AI responses for leaked identifiers and unknown tokens.
- `phi-guard batch`, `phi-guard output-scan`, `phi-guard eval` commands.
- Benchmark (`eval/`): 700 synthetic documents, 640 injection snippets, held-out templates, Presidio baseline, `eval/RESULTS.md`.
- phi-guard Studio: local web app (FastAPI + React) with remove, check, restore, batch, activity log, settings, help.
- Studio security controls: loopback bind, per-launch token, Host/Origin checks, strict CSP, in-memory uploads, idle vault clearing, keychain key storage, encrypted key export.
- Playwright E2E and axe accessibility tests; Windows/macOS/Linux PyInstaller builds and a Dockerfile.
- Docs: rewritten README with GIF and screenshots, STRIDE threat model, LEARNING.md study guide, DECISIONS.md.
- Detection improvements from dev-split analysis: name cues and propagation, negative context for order/lot numbers, lowercase postal codes, more street types, confusable and leetspeak normalization, `task_replacement` injection rule.

### Changed
- `Finding` gained `confidence` and `source`, and moved to `phi_guard.finding` (still re-exported from `detectors`).
- Name cues no longer cross line breaks.

## [0.1.0]

### Added
- Regex detectors for 10 PHI/PII types with Luhn validation and overlap resolution.
- HMAC-SHA256 pseudonymization and mask mode with an in-memory vault.
- Heuristic prompt-injection analysis (NFKC, zero-width, Base64, 8 rules).
- Hash-chained JSONL audit log; `Guard`; CLI (`scan`, `redact`, `inject`, `check`, `verify`).
