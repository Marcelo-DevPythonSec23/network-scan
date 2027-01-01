# Security Review — Cycle 007 (OS Fingerprinting)

**Base:** 5311cca (cycle-006 HEAD)
**Head:** fac1b8f (evolution/cycle-007)
**Date:** 2026-12-01
**Reviewer:** Security Auditor (defensive)
**Scope:** New passive TCP OS fingerprint collector (`fingerprint/os_fingerprint.py`), integration in `main.py`, CLI help update, 16 new tests.

---

## 1. Methodology

- `git diff 5311cca..fac1b8f` — full diff review.
- Static analysis of new code: imports, socket usage, validation, error handling, data flow.
- Dynamic adversarial loopback test: TCP server returning banner with ESC, CR, LF, NUL, and formula-injection prefix chars (`=`, `-`, `+`, `@`).
- Full test suite execution (318 tests).
- Regression check of prior cycles (001–006) security fixes.

---

## 2. Findings

### SEC7-001 — Terminal escape covers control chars; formula prefixes not escaped (INFO)

**Component:** `main.py:_safe_terminal_text` (used by os_fingerprint output at line 806)

**Description:** `_safe_terminal_text` escapes C0 (0x00–0x1F), DEL (0x7F), C1 (0x80–0x9F). It does **not** escape printable formula-injection prefixes (`=`, `-`, `+`, `@`, `~`, `|`, `;`). The os_fingerprint output is **text-only** (CLI enforces `--format text`), so CSV formula injection is not a vector here. Terminal injection via control chars **is mitigated** — verified with live banner containing `\x1b`, `\r`, `\n`, `\x00`; all rendered as `\x1b`, `\x0d`, `\x0a`, `\x00`.

**Evidence:** Loopback test output:
```
OS fingerprint (127.0.0.1): unknown - TCP/... connect attempted; \x1b[31m=cmd|/C calc!A0\x0d\x0a-HYPERLINK("http://evil.com")\x0d\x0a+SUM(1,2)\x0d\x0a@SUM(1,2)\x0d\x0a\x00trailing
```

**Impact:** Low. Only affects terminal display; no CSV/JSON output path for os_fingerprint. Formula prefixes are harmless in plain text.

**Recommendation:** No change required. Document that `--os-fingerprint` is text-only precisely to avoid CSV formula injection surface.

**Confidence:** High
**Severity:** P3 (INFORMATIONAL)

---

### SEC7-002 — Honest status labels; confidence capped at "probable" (PASS)

**Component:** `fingerprint/os_fingerprint.py:_classify_from_banner`, `assess_os`

**Description:** Classification logic:
- Returns `unknown` when only port state is known (no banner or generic service banner like HTTP/SMTP/FTP/IMAP/POP3).
- Returns `possible` (confidence 0.25) for weak OS hints (generic `SSH-`).
- Returns `probable` (confidence 0.5–0.6) for stronger hints (`OpenSSH`, `Microsoft/Windows`).
- **Never returns `identified`** — the `status` literal type includes it but the code path requires `confidence >= 0.5` for `probable` and nothing sets `identified`.

**Evidence:** Live tests:
- `SSH-2.0-OpenSSH_8.9` → `probable Linux/Unix (OpenSSH) confidence=0.5`
- `Microsoft-HTTPAPI/2.0` → `probable Windows (Windows) confidence=0.6`
- `HTTP/1.1 200 OK` → `unknown` (service banner carries no OS hint)
- Closed port / timeout → `unknown` with evidence `TCP/<port> closed (RST)` or `timeout`

**Impact:** Positive — prevents overstatement of passive banner-based inference.

**Recommendation:** Keep as is.

**Confidence:** High
**Severity:** N/A (design verified)

---

### SEC7-003 — Input validation: empty target, port range, timeout bounds, boolean rejection (PASS)

**Component:** `fingerprint/os_fingerprint.py:assess_os` (lines 43–62)

**Description:** `assess_os` validates:
- `target`: non-empty string after `strip()` (rejects `""`, `"   "`).
- `port`: `int` (not `bool`), 1–65535.
- `timeout`: `int`/`float` (not `bool`), 0 < timeout ≤ 30.0.

All invalid inputs raise `ValueError` with descriptive messages. Boolean rejection works because `isinstance(True, int)` is True but explicit `isinstance(port, bool)` check catches it.

**Evidence:** Unit tests `test_invalid_target_is_rejected`, `test_invalid_port_is_rejected` plus manual verification above.

**Impact:** Prevents misuse and ambiguous errors.

**Recommendation:** Keep as is.

**Confidence:** High
**Severity:** N/A (validation verified)

---

### SEC7-004 — Passive-only: no application request sent; single TCP connect per address (PASS)

**Component:** `fingerprint/os_fingerprint.py:assess_os` (lines 72–84)

**Description:** Code uses `socket.create_connection((target, port), timeout)` then `sock.recv(MAX_BANNER_BYTES)` **without any `send`/`sendall`**. `MAX_BANNER_BYTES = 4096`. Banner preview in evidence truncated to 200 chars. Timeout maximum 30 s enforced at argument validation. `EMFILE`/`ENFILE` re-raised (not swallowed).

**Evidence:** Source inspection — no `send`, `sendall`, `sendto`, `write`. Loopback test confirms banner read only.

**Impact:** Eliminates active probing risk; respects "passive" claim.

**Recommendation:** Keep as is.

**Confidence:** High
**Severity:** N/A (behavior verified)

---

### SEC7-005 — No new dependencies; stdlib only; no dynamic execution (PASS)

**Component:** `fingerprint/os_fingerprint.py` imports

**Description:** Imports: `errno`, `socket`, `typing.Literal`, `discovery.result.ScanResult`, `fingerprint.OS.{OSFingerprint,OSEvidence}`. All stdlib or internal. No `subprocess`, `eval`, `exec`, `importlib`, raw sockets, privilege escalation.

**Evidence:** `grep` for dangerous patterns — none found.

**Impact:** No supply-chain or runtime execution risk introduced.

**Recommendation:** Keep as is.

**Confidence:** High
**Severity:** N/A

---

### SEC7-006 — Regression: prior cycles' security fixes intact (PASS)

**Verified items:**
- **SEC3-001 (terminal escape):** `_safe_terminal_text` used at `main.py:806` for os_fingerprint evidence output. Loopback test confirms C0/DEL/C1 escaping.
- **SEC6-001/002 (discover/scan verbose escape):** Existing tests `test_evidence_is_escaped_in_discover_text_output`, `test_verbose_detail_is_escaped_in_scan_text_output` still pass.
- **CSV formula injection (EVO-006):** `--os-fingerprint` rejects `--format json|csv` at parser (line 255 in `CLI/parser.py`).
- **DB path policy (VAL-006):** Unchanged — still pending human decision.
- **IANA redirect / TLS validation / EMFILE handling:** Unchanged, tests pass.
- **Full suite:** 318 tests OK (baseline 302 + 16 new, 1 updated).

**Impact:** No regressions detected.

**Recommendation:** Continue monitoring VAL-006 and merge decisions.

**Confidence:** High
**Severity:** N/A

---

## 3. Summary Table

| ID | Component | Severity | Status |
|----|-----------|----------|--------|
| SEC7-001 | Terminal escape — formula prefixes not escaped (text-only) | P3 (INFO) | Accepted — documented limitation |
| SEC7-002 | Honest status labels, confidence capped | — | Verified — design correct |
| SEC7-003 | Input validation (target, port, timeout, bool) | — | Verified — correct |
| SEC7-004 | Passive-only, no send, banner limited, timeout bounded | — | Verified — correct |
| SEC7-005 | No new deps, no dynamic execution | — | Verified — correct |
| SEC7-006 | Prior-cycle security fixes intact | — | Verified — no regressions |

---

## 4. Mitigations in Place

1. **Terminal injection:** `_safe_terminal_text` escapes all C0, DEL, C1 control characters before any banner/evidence reaches stdout.
2. **CSV formula injection:** `--os-fingerprint` restricted to `--format text` only (parser enforcement).
3. **Passive collection:** Single `connect()` + `recv()`; no application-layer request; no raw sockets; no privileges.
4. **Honest labeling:** Status never `identified`; confidence ≤ 0.6; `unknown` when evidence insufficient.
5. **Input validation:** Rejects empty target, invalid port, timeout outside (0, 30], boolean masquerading as int/float.
6. **Resource limits:** `MAX_BANNER_BYTES=4096`, preview 200 chars, timeout ≤ 30 s, `EMFILE`/`ENFILE` re-raised.
7. **No new attack surface:** Stdlib only, no subprocess/eval, no DB writes.

---

## 5. Residual Risks / Human Review Items

- **VAL-006 (NETWORK_SCANNER_DB_PATH policy):** Still pending — not addressed in this cycle.
- **Merge of cycles 002–007:** Still pending human decision.
- **Banner spoofing:** Inherent to passive banner collection — mitigated by low confidence caps and honest `unknown`/`possible`/`probable` labels.
- **Single-port, single-connect:** No multi-port correlation; limits accuracy but reduces footprint.

---

## 6. Verdict

**APROVADO** — The increment introduces a passive TCP OS fingerprint collector that:
- Sends no application requests, uses only ordinary TCP sockets.
- Honestly reports `unknown`/`possible`/`probable` with capped confidence.
- Escapes terminal control characters via existing `_safe_terminal_text`.
- Validates all inputs at the collector boundary.
- Adds no dependencies, no dynamic execution, no privileged operations.
- Passes full regression suite (318 tests) and adversarial loopback test.

No P0/P1/P2 findings. One informational note (SEC7-001) documented and accepted.

---

## 7. Artifact

```
$ ls -la docs/evolution/SECURITY_REVIEW_CYCLE_007.md
-rw-r--r-- 1 user user 5832 Dec  1 14:32 docs/evolution/SECURITY_REVIEW_CYCLE_007.md
```
