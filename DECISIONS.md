# Design decisions

A running log of choices made while building v0.2, with the reason for each.
Newest entries are added at the end of each section.

## Project baseline

**D1. The v0.1 code was reconstructed from the spec.** The repository contained only a one-line README
when v0.2 work started. The v0.1 package (`detectors`, `redactor`, `injection`, `audit`, `guard`, `cli`,
29 tests, CI, examples) was rebuilt from the spec's description and committed and tagged `v0.1.0` as its
own commit, so it can be compared with (or replaced by) any original copy.

## Core library

**D2. `Finding` moved to `finding.py`.** Address, dictionary, and NER modules all produce findings; a
shared module avoids circular imports. `phi_guard.detectors.Finding` is still re-exported.

**D3. Confidence is a fixed per-detector estimate, not a probability.** Checksum-validated numbers
(SIN, OHIP, cards) get 0.99, email 0.98, context-cued patterns 0.9, labelled names 0.85, honorific
names 0.8, addresses 0.85, NER 0.7, custom terms and manual selections 1.0. The UI marks anything
under 0.85 "Please check". The benchmark measures real precision per type; these values are ordered
to match it, not fitted to it.

**D4. Undecided findings are removed.** `Redactor.redact(keep=...)` takes the spans to *keep*. Anything
the client did not explicitly keep is redacted, so a buggy or stale client fails safe.

**D5. Manual selections beat every detector.** A manual span wins any overlap (priority 200) and cannot
be "kept". Custom always-remove terms come next (110).

**D6. Never-remove terms are applied before overlap resolution**, so a lower-priority finding hidden
under a suppressed one can still be reported. Digit-heavy terms compare digits only, so a clinic phone
number matches whatever formatting it appears in.

**D7. SINs starting with 0 or 8 are rejected.** Those ranges are not issued to individuals; rejecting them
cuts false positives from 9-digit order numbers.

**D8. Document type is decided by content (magic bytes), and must agree with the extension.** A renamed
executable or a ZIP renamed `.docx` is rejected with a plain-language message.

**D9. .docx headers and footers are scanned.** Letterhead and footers often carry patient names. They are
extracted (header first, footer last) and redacted in the output copy.

**D10. Redacted .docx output simplifies formatting only inside changed paragraphs.** Paragraph and table
structure is preserved; within a paragraph that contained patient details, all text takes the first
run's formatting. Untouched paragraphs keep their formatting exactly.

**D11. PDFs are redacted to .txt.** Rewriting text inside a PDF safely (without leaving the original text
in the content stream) needs a heavier toolchain. Batch output for a PDF is a `.txt`; this is stated in
the UI and README.

**D12. Batch summary CSV escapes formula-like cells** (`=`, `+`, `-`, `@`) to prevent CSV injection when the
sheet is opened in a spreadsheet.

**D13. Injection findings report offsets in the original text.** Normalization (NFKC, zero-width removal)
changes string length, so `normalize_with_map` keeps a per-character origin map for highlighting.

## Evaluation

**D14. Gold labels follow a "patient and relatives" scope** (as in HIPAA Safe Harbor). Clinician names are
marked `ignore`: a system that removes them is neither rewarded nor penalized. The clinic's own phone, fax,
address and postal code are deliberately *unlabelled* hard negatives.

**D15. Dev and test splits use different seeds; the test split also has held-out templates.** Because the
same person wrote the generator and the rules, a test split from the same templates would only measure
how well the rules fit their author's own phrasing. 20% of test documents use a nursing-handover template,
and about 30% of test injection snippets use phrasings, that never appear in dev. Results are reported for
seen and held-out templates separately.

**D16. Rules were frozen in a commit before the first test run** ("Freeze detection and injection rules
before first test-split run"). All rule changes in v0.2 were driven by dev-split errors only.

**D17. Presidio runs out of the box with spaCy `en_core_web_lg`**, its recommended model, so the baseline is
not handicapped by a small model. Overlapping Presidio results are resolved by score then length (the same
rule its anonymizer uses) so duplicates are not double-counted. Presidio could be extended with Canadian
recognizers; the comparison is explicitly against the default configuration.

**D18. Leakage counts characters, not types.** A document leaks if any character of any labelled identifier
is left uncovered by any prediction, whatever label the system used. This is what matters for privacy;
type mistakes are measured separately by per-type F1.

**D19. Chart colours come from a validated categorical palette** (adjacent-pair colour-vision-deficiency
separation checked), with at most three series per chart, a legend for multi-series charts, and text in ink
colours rather than series colours.

**D20. One detector change after the freeze, with zero effect on reported numbers.** A Studio API test found
that the labelled-name cue (`Patient:` etc.) used `\s*`, which could cross a line break and grab the next
line's label as a name. It was changed to same-line whitespace. The benchmark was re-run: every precision,
recall, F1 and leakage figure on the test split was identical, so RESULTS.md was not regenerated.

## Studio backend

**D21. The session token travels in the URL fragment** (`#token=...`). Fragments are never sent to the server
or written to server logs; the page reads it, keeps it in memory, and removes it from the address bar.

**D22. Uploads are kept in memory.** Starlette spools multipart files larger than 1 MB to a temporary file on
disk. Studio raises that limit to the configured upload ceiling, and a test fails if any temporary file is
created while uploading a 5 MB document.

**D23. File names are never written to the activity log.** Names like `Whitfield_E_referral.docx` are patient
details. The log records the file type and size only. (Batch `summary.csv` does list file names: it is a file
the user explicitly downloads, alongside the redacted files themselves.)

**D24. Batch upload paths are sanitized** (no `..`, drive letters or absolute paths) to prevent "zip slip" when
the user extracts the result ZIP.

**D25. Keychain fallback is an obfuscated file, labelled as such.** Without an OS keychain there is no secret to
protect the key with, so the fallback file is AES-GCM-encrypted under a key derived from machine identity and
user name (scrypt), with 0600 permissions. It stops casual copying to another machine, not an attacker running
as the same user. Settings says "Stored in a protected file (less secure than the system keychain)".

**D26. Key export uses scrypt (n=2^15, r=8, p=1) + AES-256-GCM** with a random salt and nonce, and a minimum
password length of 10. Import refuses absurd scrypt parameters so a crafted file cannot cause a CPU/memory DoS.

**D27. Live preview calls are not logged.** `/api/redact` writes an activity entry only when `final=true`
(Copy or Download), so toggling Keep/Remove does not flood the log.

**D28. Polling `/api/session` does not count as activity**, so the idle countdown is not reset by the page
that displays it.

**D29. Unexpected errors return a generic message.** Exception text could contain patient details, so it is
never echoed to the browser.

## Studio frontend

**D30. The built UI is committed** to `src/phi_guard_studio/static/` so `pip install -e ".[studio]"` works
without Node.js. It is generated by `make studio-ui` (Vite) and must not be edited by hand; CI rebuilds it.

**D31. Tailwind CSS v3 (not v4)** for its stable, widely documented configuration. No component framework:
a small set of hand-written components keeps the bundle small (about 70 KB gzipped) and the markup accessible.

**D32. Highlights carry a visible text label** ("NAME", "HEALTH CARD NUMBER") inside each coloured mark, so
meaning never depends on colour (WCAG 1.4.1). Labels are excluded from selection offsets.

**D33. Manual "Also remove this" works by selection or by typing a phrase.** Text selection is mouse-friendly;
the typed phrase form is the keyboard and screen-reader path, and removes every exact occurrence.

**D34. The session token is kept in `sessionStorage`** (not `localStorage`) so a refresh keeps working while the
tab is open. It is not patient data. A unit test checks no patient text reaches browser storage.

**D35. Pages with work in progress stay mounted** when the user navigates away, so moving to Restore names and
back does not lose a review. The Activity log and Settings reload each time they are opened.

## Packaging

**D36. PyInstaller one-folder builds, unsigned.** One-folder starts faster than one-file and is easier to
inspect. Builds are not code-signed (that needs paid certificates), so Windows SmartScreen and macOS
Gatekeeper show a warning on first launch; the README explains how to open it. Optional heavy packages
(spaCy, numpy, Pillow) are excluded: the desktop build is about 35 MB zipped, without NER.

**D37. The frozen app keeps a console window.** It shows the address (with token) to open, and closing it
stops Studio, which also clears the in-memory vault. This is clearer for non-technical users than a hidden
background process.

**D38. Docker: Studio listens on 0.0.0.0 inside the container** (required for port forwarding) with
`--allow-network`, runs as a non-root user, and the docs always publish the port to `127.0.0.1` only.
The data folder is created with the right owner before it is declared a volume (a bug found by running the
image). A CI job builds the image and smoke-tests the token check and the non-root user.

## Scanned documents (OCR), v0.3

**D39. Tesseract is the OCR engine.** Compared on dev documents rendered as scans and faxes, Tesseract 5 had a
0% character error rate on clean scans (RapidOCR, the pip-only alternative: 12.8%), found more identifiers on
standard faxes (94% vs 79%), was about 3x faster, and reads French. It is Apache-2.0 licensed and runs fully
offline. The cost is that it is a separate program to install or bundle (D43).

**D40. Tesseract runs as a separate process fed through pipes, not via `pytesseract`.** `pytesseract` writes
every image and its output to temporary files, which would put scanned patient documents on disk. Studio sends
the PNG on stdin and reads TSV on stdout. A separate process also isolates crashes on malformed images, and each
page has a 90-second limit. A test runs OCR with the temp directory pointed at an empty folder and fails if
anything appears; running the Docker image showed no new files after OCR.

**D41. Image cleanup and layout were chosen on dev data only.** A 3x3 median filter (removes fax speckle) raised
identifiers found on dev faxes from 89% to 94% and on bad faxes from 74% to 82%; upscaling was inconsistent and
was dropped. Tesseract's automatic page layout (psm 3) scored the same as single-column modes on dev and copes
better with letterheads and columns, so it was chosen. The pipeline was frozen in a commit before the test run.

**D42. Visual redaction outputs an image-only PDF with one box per detail per line.** Black boxes are drawn over
whole words (when in doubt, black it out). Words of one detail on the same line are merged into one box, so the
box doesn't reveal word count or length (found on dev data, committed before the test run). The PDF has no text
layer, so nothing survives "under" the boxes. The download is disabled if the user edited the OCR text, because
the server re-runs OCR (deterministic) to reproduce the reviewed offsets and an edited text would not match.

**D43. Windows builds bundle Tesseract; macOS and Linux use a system install.** The release workflow installs
Tesseract on Windows (with French data) and copies it into the app's `tesseract/` folder, where Studio looks
first. Bundling Tesseract's shared libraries on macOS reliably needs extra tooling, so macOS users install it
with Homebrew; Studio shows install guidance when it's missing, and typed documents work without it. The Docker
image includes Tesseract. The Windows bundling step runs only in the release workflow and could not be tested in
this session.

**D44. Safety limits for images.** At most 30 OCR pages per document; pages rendered at 300 dpi and capped at 40
megapixels; Pillow's decompression-bomb warning is treated as an error. Fax images at 204x98 dpi are stretched to
square pixels before recognition so letters aren't squashed.

**D45. The OCR benchmark measures leaks the way a privacy officer would.** A detail "survives" if it still appears
in the redacted output exactly or within an edit distance of len/6 (a misread `Whitfie1d` still reveals the
name), and names are checked word by word. The black-box check uses the renderer's exact character positions
and counts a detail hidden only if 98% of its ink is under a box. Re-reading the redacted scan with OCR was
rejected as a metric: a detail the OCR misread (and so didn't box) tends to be misread again, so it looked
hidden when a person could still read it.

## phi-guard Sentry (network-wide AI control), v0.4

The owner asked for "the sentry" as a **network** control that blocks AI sites and APIs for every device,
including phones, rather than a per-computer tool. The portfolio spec's `fhir-sentry` (a FHIR API auditor) is
a different project; the name was reused at the owner's request and fhir-sentry remains a possible separate
project.

**D46. DNS is the enforcement point.** It is the one service every device on a network uses, DHCP hands it out
automatically (no agent, so personal phones are covered on the Wi-Fi), and it never needs to see content. The
alternatives were rejected: an explicit web proxy needs per-device settings; a TLS-inspecting proxy needs a
certificate on every device and decrypts staff traffic (privacy cost and a high-value target); SNI filtering
on the router is defeated by Encrypted Client Hello and requires being inline. DNS filtering's bypasses are
documented and narrowed by generated firewall rules (D51).

**D47. Lives in the phi-guard repository as `phi_guard_sentry` with a `[sentry]` extra.** This session can only
push to this repository and branch. It reuses phi-guard's hash-chain format and its redactor (D53), and can be
split into its own repository later with `git subtree split`. The core `phi_guard` package stays
dependency-free; Sentry adds `dnslib` (small, pure Python, no transitive dependencies) for DNS parsing instead of
a hand-written parser.

**D48. Three actions (block, watch, allow) per category, with explicit domain rules beating categories, and the
most specific name winning.** This lets a clinic block AI chat but allow the API for its approved workstation
only, or allow one site under a blocked brand, without ordering rules by hand. A rule in both the allow and
block list of the same layer is a validation error rather than a silent precedence choice.

**D49. Blocked names get `0.0.0.0` / `::` by default, with a 60-second TTL.** NXDOMAIN is available, but some
apps retry NXDOMAIN aggressively or fall back to other resolvers; a null address fails fast. The short TTL makes
policy changes effective within a minute. Signal names (Firefox canary, iCloud Private Relay) always get
NXDOMAIN, because that is the answer their vendors document. A "blockpage" mode exists for plain HTTP, with the
limitation stated (no TLS interception).

**D50. Only AI lookups are logged, with pseudonymous devices by default.** A full DNS log is a browsing history
of every employee; that is disproportionate for this purpose. Device labels are `HMAC-SHA256(secret, ip)`
truncated to 40 bits: stable per device, not reversible without the key. Admins can choose IP addresses (to
find a machine) or nothing. Day files are kept 90 days.

**D51. Firewall rules are generated, never applied.** Router changes can take a site offline, so the sentry
writes rules for nftables, iptables, MikroTik and step-by-step text for OPNsense/pfSense and UniFi, each headed
"review before applying". DoH server addresses are a short curated list of the large public resolvers; it will
never be complete, which is why the domain list and the browser signals are used as well.

**D52. Server settings and policy are separate files.** What the sentry listens on and where it forwards
(`sentry.json`) can only be changed on the machine; what it blocks (`policy.json`) is edited in the console.
A stolen console session therefore cannot redirect the clinic's DNS to an attacker's server.

**D53. Access-request reasons go through phi-guard before they are stored.** Staff asking for an AI tool are
likely to describe the task ("summarise Mrs X's referral"). Masking the reason keeps the request queue free of
patient details; the stored text shows `[PATIENT_NAME]`-style labels instead.

**D54. The admin console is HTTPS by default with a generated self-signed certificate, and refuses plain HTTP
off loopback.** A password typed on a clinic Wi-Fi must not cross it in clear text. Self-signed causes a browser
warning; the docs explain replacing it with an internal CA certificate. One admin password (scrypt) was chosen
over user accounts for a first version; the admin audit log records the address of each action.

**D55. Exports for existing DNS and firewalls instead of trying to replace a hospital's DNS.** RPZ (BIND,
Infoblox, PowerDNS), Windows DNS policies, Unbound, dnsmasq, adblock-style, regex, hosts and a plain feed for
firewall external lists. Exports are built from the default policy; group exceptions are stated as not
included. Allowed names under a blocked parent are exported as pass-through rules where the format allows it.
The firewall feed uses a secret URL (an HMAC of the key and a rotation counter) because firewalls pull lists
without logging in; it exposes only the block list.

**D56. The catalogue is curated by hand, dated, and has no automatic updates.** Automatic list downloads would be
an outbound call and a supply-chain risk (a poisoned list could block the EMR). Instead the catalogue is in
code, reviewed with the rest of the code, tested against 73 everyday names that must never match, and dated so
a stale copy is obvious. AI writing helpers default to Watch because blocking spelling tools without warning
causes immediate complaints.

**D57. Containers listen on port 53 as an unprivileged user.** The Docker image grants the Python binary only
`cap_net_bind_service`; compose drops every other capability and mounts the file system read-only; host
networking keeps real device addresses for groups and the log. The systemd unit uses
`AmbientCapabilities=CAP_NET_BIND_SERVICE` and systemd sandboxing. Running the image exposed one bug (no IPv6
inside the container stopped the service); the sentry now skips an unavailable IPv6 listener with a warning but
refuses to start with no listener at all.

**D58. Performance is measured, not assumed.** `eval/sentry_bench.py` runs the real service on loopback with
clients in separate processes (in-process clients competed for Python's lock and halved the numbers). About
4,000 blocked and 6,000 cached lookups a second on one core is far above a clinic's peak, and the docs direct
hospitals to the exports rather than one Python process.

