# Security Review — EVO-006 (Structured Output JSON/CSV)

**Branch:** `evolution/cycle-006`  
**Base:** `cd93748`  
**Head:** `ddba1b1`  
**Date:** 2026-12-01  
**Auditor:** Security Auditor (defensive)  
**Tools:** Manual code review, `git diff`, unit test execution (300 tests pass), adversarial loopback test

---

## Scope

New attack surface introduced in EVO-006:
- `--format text|json|csv` for `scan`, `discover`, `services`, `http`
- `CLI/output.py` — serialization (native JSON types, CSV flattening, formula prefix `'` for cells starting with `= + - @ TAB CR`)
- `CLI/parser.py` — `_add_output_format`, text-only enforcement for `--os-fingerprint`/`--update-knowledge`
- `main.py` — banner to stderr in structured mode, row accumulation + `render_rows`

Previously existing security controls (cycles 001–005) re-verified for regressions.

---

## Methodology

1. `git diff cd93748..ddba1b1` — full diff review for injection, leakage, DoS, dynamic execution, improper SQLite writes
2. CSV escape logic review (`_safe_cell`, `_flatten`, `_FORMULA_PREFIXES`)
3. JSON rendering review (`json.dumps` with `ensure_ascii=False`, native types, `null` handling)
4. Memory accumulation analysis (row lists vs. limits: 1024 hosts, 32 ports, 64 KiB HTTP response, 64 headers)
5. Terminal escape review (`_safe_terminal_text` coverage in text mode)
6. Regression check of cycles 001–005 controls
7. Adversarial loopback: local HTTP server returning headers/values starting with `= + - @ TAB CR`; verified JSON/CSV with `od -c`/repr

---

## Findings Summary

| ID | Severity | Component | Description |
|----|----------|-----------|-------------|
| SEC6-001 | LOW | `main.py` (`_run_discovery`) | Discover text output does not escape control characters in `evidence` field |
| SEC6-002 | INFORMATIONAL | `main.py` (`main` scan text output) | Scan text output does not escape `detail` field (defense in depth) |
| SEC6-003 | INFORMATIONAL | `main.py` (all commands) | Row accumulation in memory before rendering; bounded by current limits but not streaming |

---

## Detailed Findings

### SEC6-001 — Discover text output lacks terminal escape for evidence

**Component:** `main.py`, function `_run_discovery`, lines 212, 214  
**Description:**  
Text-mode output for `discover` prints `outcome.evidence` directly without `_safe_terminal_text`:
```python
print(f"{host} up ({outcome.evidence})", flush=True)
print(f"{host} unresponsive ({outcome.evidence})", flush=True)
```
The evidence string is constructed in `discovery/hosts.py` from probe results (e.g., `"TCP/80 open"`, `"TCP/80 closed (RST)"`, `"TCP/80 timeout"`, or `"TCP/80 {OSError message}"`). While current probe paths generate only port numbers and fixed strings, an OS error message *could* theoretically contain control characters.

**Impact:**  
Terminal control sequence injection (ANSI, OSC, etc.) if an OS error message contains raw control bytes. Low probability; OS error messages are typically ASCII.

**Conditions:**  
- Text mode (`--format text` or default)
- `discover` command
- Probe triggers an `OSError` with a message containing control characters (unlikely but possible on exotic platforms)

**Evidence:**  
Code inspection; other commands (services, http, scan verbose) correctly use `_safe_terminal_text`.

**Recommendation:**  
Wrap `outcome.evidence` with `_safe_terminal_text()` in both print statements.

**Validation Criterion:**  
Unit test injecting `\x1b[31m` into a mock `HostResult.evidence` asserts escaped output `\\x1b[31m` in stdout.

**Confidence:** High  
**Severity:** LOW (P3)

---

### SEC6-002 — Scan text output does not escape `detail` field (defense in depth)

**Component:** `main.py`, function `main` (scan path), line 763  
**Description:**  
Verbose scan output prints `result.detail` without escaping:
```python
if result.detail:
    print(f"  detail: {result.detail}")
```
`detail` comes from `ScanResult` which receives exception class names and messages from `discovery/tcp.py` and `discovery/udp.py` (e.g., `"ConnectionResetError: [Errno 104] Connection reset by peer"`). These are OS-generated and unlikely to contain control characters.

**Impact:**  
Theoretical terminal injection if an OS error message contains control bytes. No known exploit path.

**Conditions:**  
- Text mode, `--verbose`
- Scan command
- Probe triggers `ConnectionResetError` or `OSError` with exotic message

**Evidence:**  
Code inspection; `reason` field (line 761) is a literal enum and safe.

**Recommendation:**  
Apply `_safe_terminal_text(result.detail)` for consistency and defense in depth.

**Validation Criterion:**  
Unit test with mocked `ScanResult(detail="evil\x1b[31m")` asserts escaped output.

**Confidence:** Medium  
**Severity:** INFORMATIONAL (P4)

---

### SEC6-003 — In-memory row accumulation before rendering

**Component:** `main.py` — `_run_discovery`, `_run_services`, `_run_http`, `main` (scan)  
**Description:**  
All structured-output commands accumulate every row in a list (`rows: list[dict] = []`) and call `render_rows` once at the end. Limits:
- Discovery: ≤ 1024 hosts × 32 ports = 32,768 probes
- Services/HTTP: ≤ 1 target (or resolved addresses) × 32 ports
- Scan: profile-dependent (default profile ~1000 ports), but single target

Each row is a dict with ~5–10 fields; HTTP rows include nested headers (≤64), evidence, TLS. Worst-case memory: ~32k rows × ~2 KiB ≈ 64 MiB, well within typical limits.

**Impact:**  
No practical DoS with current CLI-enforced limits. If limits were raised or bypassed, memory could grow unbounded.

**Conditions:**  
- Structured output (`--format json|csv`)
- Very large target sets (CIDR near 1024 hosts, max ports)

**Evidence:**  
Code inspection; no streaming/chunked rendering.

**Recommendation:**  
Document the accumulation behavior in README (already noted: "produces a single document at the end of execution; no line-by-line streaming"). Consider adding a hard cap on `rows` length or streaming CSV/JSON for future large-scale use.

**Validation Criterion:**  
Load test with 1024 hosts × 32 ports confirms memory < 200 MiB.

**Confidence:** Medium  
**Severity:** INFORMATIONAL (P4)

---

## Verified Controls (No Regression)

| Control | Cycle | Status | Evidence |
|---------|-------|--------|----------|
| DB path validation (traversal, `%2f`, symlinks) | 001 | ✅ | `knowledge/database.py` lines 52–113 |
| SQLite 0600 permissions on create | 001 | ✅ | `database.py` line 128: `os.open(..., 0o600)` |
| IANA redirect origin validation (HTTPS, www.iana.org) | 002 | ✅ | `knowledge/api.py` `_IanaRedirectHandler` |
| Terminal escape for knowledge/profiles/services/http | 003 | ✅ | `_safe_terminal_text` used in all text outputs |
| EMFILE/ENFILE re-raised with actionable guidance | 004 | ✅ | `_FILE_DESCRIPTOR_ERRNOS` re-raised in tcp/udp/http/hosts |
| TLS chain not validated (by design, documented) | 005 | ✅ | `fingerprint/http.py` `context.verify_mode = ssl.CERT_NONE`; banner `[cert not validated]` |

All 300 unit tests pass (`python3 -m unittest discover tests -v`).

---

## Adversarial Loopback Test

**Setup:** Local HTTP server on `127.0.0.1:33141` returning:
```
HTTP/1.1 200 OK
X-Evil-Equals: =cmd()
X-Evil-Plus: +1
X-Evil-Minus: -1
X-Evil-At: @SUM(A1)
X-Evil-Tab: \t=1
X-Evil-CR: \r=1
X-Normal: normal-value
```

**JSON Output (`--format json`):**
- Preserves native types (`status_code: 200`, `port: 33141`, `null` for missing TLS)
- Formula characters intact in header values (`"value": "=cmd()"`)
- Unicode preserved (`ensure_ascii=False`)
- No extra output on stdout (banner/summary on stderr)

**CSV Output (`--format csv`):**
- Headers flattened to single cell: `X-Evil-Equals: =cmd(); X-Evil-Plus: +1; ...`
- Cell starts with `X` (not a formula char) → no apostrophe prefix (correct)
- `test_csv_nested_value_not_at_cell_start_is_not_a_formula` confirms this behavior
- If a *cell* starts with formula char (e.g., `limitations: ["=HYPERLINK(...)]`), `_safe_cell` prefixes `'` (verified by unit test)

**Text Output:**
- Control characters in headers escaped to `\x1b` format (verified by `test_control_characters_in_headers_are_escaped`)

---

## Verdict

**APROVADO COM RESSALVAS**

The structured output feature is functionally correct and secure for its intended use. The CSV formula injection protection follows the standard "prefix apostrophe when cell starts with formula character" approach. JSON preserves data fidelity. Terminal escape coverage is comprehensive except for two minor gaps in `discover` and scan `verbose` detail (SEC6-001, SEC6-002).

### Required Mitigations (before merge)

1. **SEC6-001**: Apply `_safe_terminal_text(outcome.evidence)` in `_run_discovery` lines 212, 214.
2. **SEC6-002**: Apply `_safe_terminal_text(result.detail)` in scan verbose output line 763.

### Residual Risks (require human review)

- Memory accumulation pattern (SEC6-003) is acceptable at current limits but should be revisited if CIDR/port limits increase.
- CSV formula protection is presentation-only; consumers treating CSV as raw data must strip leading `'` (documented in README).
- No schema versioning for JSON/CSV (documented as known limitation).

---

## Report Artifact

```
ls -la docs/evolution/SECURITY_REVIEW_CYCLE_006.md
```
