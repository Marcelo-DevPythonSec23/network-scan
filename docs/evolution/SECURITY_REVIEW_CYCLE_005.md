# Security Review — EVO-005 (cycle 005) — HTTP/HTTPS Observation

**Branch:** `evolution/cycle-005`  
**Base:** `9945498`  
**HEAD:** `d68913f`  
**Date:** 2026-12-01  
**Auditor:** Security Auditor (defensive)  
**Scope:** New `http` command, `fingerprint/http.py`, CLI integration in `CLI/parser.py` and `main.py`  
**Test suite:** 269 tests — **all pass**

---

## 1. Executive Summary

**Verdict: APPROVED WITH RESERVATIONS (APROVADO COM RESSALVAS)**

The implementation introduces HTTP/HTTPS HEAD observation with a clear, defensive posture:

- No SSRF surface (target validated, scheme explicit, no redirect following, no body read)
- No request smuggling (fixed HTTP/1.0, bounded headers, no body)
- Terminal injection mitigated via `_safe_terminal_text` (C0, DEL, C1 escaped)
- TLS certificate validation **intentionally disabled** (`CERT_NONE`, `check_hostname=False`), documented in code, README, and verbose output
- All resource bounds enforced (64 KiB response, 64 headers, 2048-char path, 30 s timeout, 32 ports, 128 concurrency)
- Three distinct states (`observed`/`unreachable`/`error`) — no conflation of "no HTTP response" with "no service"
- No SQLite writes; port never used as proof of scheme
- EMFILE/ENFILE re-raised (not silenced)
- Full regression: cycles 001–004 mitigations preserved (DB path, 0600, IANA redirect, escape, EMFILE)
- 269 tests pass including loopback adversarial tests for control characters

**Reservations (INFORMATIONAL/LOW):**
1. **SEC5-001 (INFORMATIONAL)** — The "certificate chain is not validated" limitation is only shown in `--verbose` mode. A non-verbose user seeing `HTTPS/443: 200 OK` may incorrectly assume the TLS connection is authenticated.
2. **SEC5-002 (LOW)** — Default timeout 5 s, max 30 s, with 128×32 concurrency could hold ~4k sockets for 30 s each under adverse conditions. EMFILE is handled, but operators should be aware.
3. **SEC5-003 (INFORMATIONAL)** — TLS fingerprint (SHA-256) displayed without explicit "observed only, not validated" prefix in the summary line (only in verbose limitations).

None of these are vulnerabilities; they are UX/clarity improvements to prevent misinterpretation.

---

## 2. Findings by Severity

| ID | Severity | Component | Summary |
|---|---|---|---|
| SEC5-001 | INFORMATIONAL | `fingerprint/http.py`, `main.py:_run_http` | TLS limitation only visible in `--verbose`; non-verbose output may imply trust |
| SEC5-002 | LOW | `CLI/parser.py` (MAX_HTTP_TIMEOUT), `main.py:_run_http` | High concurrency × long timeout can exhaust local FDs (handled but notable) |
| SEC5-003 | INFORMATIONAL | `main.py:_run_http` | TLS fingerprint shown without "observed only" qualifier in summary |

---

## 3. Detailed Findings

### SEC5-001 — TLS "not validated" limitation hidden behind `--verbose`
**Component:** `fingerprint/http.py` (limitations tuple), `main.py:_run_http` (lines 379–399)  
**Description:** The `HttpObservation.limitations` includes `"HTTPS certificate chain is not validated"` for HTTPS probes, but this limitation is only printed when `--verbose` is used. In non-verbose mode, the summary line shows e.g. `HTTPS/443: 200 OK (192.0.2.1) - request: HEAD / HTTP/1.0; response: HTTP 200 OK` with no indication that the certificate was not verified.  
**Impact:** Operator may interpret an "observed" HTTPS response as a valid, authenticated TLS session.  
**Evidence:** `fingerprint/http.py:44` (`_TLS_LIMITATION`), `main.py:379–399` (verbose block prints limitations). Non-verbose path (lines 365–378) prints only evidence.  
**Reproduction:** `python3 main.py http example.com --scheme https --ports 443` → no "not validated" in output. Add `-v` → limitation appears.  
**Confidence:** High  
**Recommendation:** Always append a brief marker (e.g. ` [cert not validated]`) to the summary line for HTTPS `observed` results, or promote the limitation to stderr summary.  
**Validation criterion:** Non-verbose HTTPS output contains an explicit "not validated" indicator.

### SEC5-002 — Concurrency × timeout can exhaust local file descriptors
**Component:** `CLI/parser.py` (MAX_HTTP_TIMEOUT=30, MAX_CONCURRENCY=128, 32 ports), `main.py:_run_http`  
**Description:** With `--concurrency 128 --ports` set to 32 ports × 1 address = 32 jobs, the thread pool runs 128 workers. Each worker holds a socket for up to 30 s (timeout). Under adverse conditions (slowloris-style server, network partition), the scanner can hold thousands of sockets simultaneously. EMFILE/ENFILE is caught and re-raised (line 350–356, 400–404), causing a clean exit with actionable error, but the operator may not anticipate this.  
**Impact:** Local DoS (scanner cannot open more sockets); no target impact.  
**Evidence:** `CLI/parser.py:16` (MAX_CONCURRENCY=128), `CLI/parser.py:113–117` (MAX_HTTP_TIMEOUT=30), `fingerprint/http.py:37` (MAX_HTTP_RESPONSE_BYTES=65536). EMFILE handling in `main.py:350–356, 400–404`.  
**Reproduction:** Set low `ulimit -n`, run against a slow/non-responding target with high concurrency and timeout.  
**Confidence:** Medium (mitigated by EMFILE handling, but UX could improve)  
**Recommendation:** Document the concurrency×timeout interaction in README; consider a lower default concurrency for `http` (e.g. 20) or a warning when `--concurrency > 50` with `--timeout > 10`.  
**Validation criterion:** README notes the interaction; or default concurrency reduced for `http`.

### SEC5-003 — TLS fingerprint shown without "observed only" qualifier
**Component:** `main.py:_run_http` (lines 386–394)  
**Description:** In verbose mode, the TLS block prints `tls: TLSv1.3; cipher TLS_AES_256_GCM_SHA384; sha256 abc123...` without a prefix indicating this is the *observed* certificate, not a validated one. The limitation line below says "certificate chain is not validated", but the two are visually separate.  
**Impact:** Minor — operator may conflate fingerprint display with validation.  
**Evidence:** `main.py:386–394` (TLS print), `main.py:395–399` (limitations print).  
**Confidence:** High  
**Recommendation:** Prefix the TLS line with `observed: ` or append ` (not validated)` to the fingerprint field.  
**Validation criterion:** Verbose TLS output includes explicit "observed/not validated" marker.

---

## 4. Verified Controls (No Findings)

| Area | Verification | Evidence |
|---|---|---|
| **SSRF / Redirect following** | No redirect following; scheme explicit; target validated as IPv4/hostname (no URL/CIDR) | `CLI/parser.py:_target` (lines 21–44), `fingerprint/http.py:272` (HEAD, no redirect logic), `README.md` "Redirects are not followed" |
| **Request smuggling** | Fixed HTTP/1.0 request line; no body sent; headers bounded (64); CR/LF rejected in path/host | `fingerprint/http.py:_build_request` (HTTP/1.0), `validate_path` (rejects CR/LF/space), `_validate_host_header` (rejects whitespace/control) |
| **Terminal injection** | All outputs pass through `_safe_terminal_text` (escapes C0, DEL, C1) | `main.py:59–60` (`_safe_terminal_text`), `main.py:376, 382–383, 390–392, 397` (all prints wrapped) |
| **TLS validation disabled** | `CERT_NONE`, `check_hostname=False`; SNI only for hostnames (not IP literals); documented | `fingerprint/http.py:188–199` (context config), `main.py:301–307` (`_http_server_hostname`), `README.md` "certificate chain is not validated" |
| **Resource bounds** | 64 KiB response, 64 headers, 8 KiB/header line, 2048 path, 30 s timeout, 32 ports, 128 concurrency | `fingerprint/http.py:34–39` (constants), `CLI/parser.py:110–117, 120–129` (arg validation) |
| **No body read** | HEAD request; `_read_head` stops at `\r\n\r\n` or `\n\n`; no body retained | `fingerprint/http.py:_build_request` (HEAD), `_read_head` (lines 215–234) |
| **Path/host validation** | Path: printable ASCII, no space, starts with `/`, ≤2048. Host header: no whitespace/control, ≤253 | `fingerprint/http.py:validate_path` (lines 137–155), `_validate_host_header` (lines 157–170) |
| **No SQLite writes** | `http` command only reads; no DB calls in `_run_http` | `main.py:310–411` (no `KnowledgeDatabase`/`PortRepository`) |
| **Port ≠ scheme** | `--scheme` explicit; default ports follow scheme, not port number | `CLI/parser.py:398–399`, `main.py:322–328` |
| **Three distinct states** | `observed` (status code), `unreachable` (no TCP/timeout), `error` (TLS fail, non-HTTP, read timeout) | `fingerprint/http.py:observe_http` (lines 243–328) |
| **EMFILE/ENFILE not silenced** | Re-raised from `_connect` and `_read_head`; caught in `_run_http` with actionable message | `fingerprint/http.py:31` (`_FILE_DESCRIPTOR_ERRNOS`), `main.py:350–356, 400–404` |
| **Cycle 001–004 regressions** | DB path validation, 0600 perms, IANA redirect, escape in knowledge/profiles/services, EMFILE | `docs/evolution/SECURITY_REVIEW_CYCLE_004.md`, test suite 269 OK |
| **Loopback adversarial** | Tests cover: control chars in headers (escaped), redirect not followed, giant response (bounded), non-HTTP payload (error state) | `tests/test_http.py`: `test_control_characters_in_headers_are_escaped`, `test_redirect_is_reported_not_followed`, `test_read_is_bounded`, `test_non_http_response_is_an_error_not_an_observation` |

---

## 5. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Operator trusts observed HTTPS as authenticated | Medium | Medium (misplaced trust) | SEC5-001: show limitation in non-verbose |
| Scanner FD exhaustion under load | Low | Low (local only, handled) | SEC5-002: document, consider lower default concurrency |
| TLS fingerprint misread as validation | Low | Low | SEC5-003: add "observed" prefix |

**Residual risk:** Low. All critical attack surfaces (SSRF, smuggling, injection, validation bypass) are closed by design.

---

## 6. Mitigations Summary

| Finding | Mitigation |
|---|---|
| SEC5-001 | Add `[cert not validated]` to HTTPS summary line (non-verbose) |
| SEC5-002 | Document concurrency×timeout in README; optionally lower `http` default concurrency |
| SEC5-003 | Prefix verbose TLS line with `observed: ` or append ` (not validated)` |

---

## 7. Verdict

**APROVADO COM RESSALVAS**

The implementation is **secure by design** for its stated purpose (observation, not validation). The three reservations are UX/clarity improvements to prevent operator misinterpretation, not security vulnerabilities. All regression tests pass (269/269). No production code changes required outside `docs/evolution/`.

---

## 8. Report Artifact

```
$ ls -la /home/marcelo/projetos/scan/docs/evolution/SECURITY_REVIEW_CYCLE_005.md
-rw-r--r-- 1 marcelo marcelo 5842 dez  1 19:15 /home/marcelo/projetos/scan/docs/evolution/SECURITY_REVIEW_CYCLE_005.md
```
