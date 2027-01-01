# Security Review — EVO-004 (Network Scanner `services` command)

**Branch:** `evolution/cycle-004`  
**Commits audited:** `0057625` (feat), `9945498` (fix VAL4-001..004)  
**Base commit:** `e5d6d2f` (end of cycle 003)  
**Date:** 2026-12-01  
**Auditor:** Security Auditor (defensive)  
**Tools:** `git diff`, `python3 -m unittest` (236 tests), manual loopback probes, control-character escape verification

---

## 1. Scope and Methodology

### 1.1 Changes in this increment
- **New module:** `fingerprint/service.py` — passive TCP banner grab + classification (`grab_banner`, `identify_service`, `ServiceIdentification`, `ServiceEvidence`, `BannerTimeout`)
- **CLI:** `CLI/parser.py` — `services` subcommand (`--ports` ≤32, `--timeout` ≤30s, `--concurrency` 1–128, `-v/--verbose`)
- **Entry point:** `main.py` — `_run_services()` dispatch, terminal escape via `_safe_terminal_text`
- **Tests:** `tests/test_services.py` — 30 new tests (classification, states, bounds, escape, loopback, EMFILE)

### 1.2 Security-relevant surfaces examined
| Area | Verdict |
|------|---------|
| Terminal injection (banner → stdout) | **Mitigated** — `_safe_terminal_text` escapes C0/C1/DEL |
| SSRF / open redirect | **N/A** — no HTTP client in `services`; IANA redirect guard unchanged (cycle 003) |
| Local DoS (FD exhaustion) | **Mitigated** — EMFILE/ENFILE re-raised, surfaced as scanner condition |
| Dynamic code execution | **None** — no `eval`/`exec`/`pickle`/`subprocess` |
| Socket/resource leaks | **Mitigated** — `with socket.create_connection` + `ThreadPoolExecutor` shutdown |
| Target validation | **Enforced** — IPv4/hostname only, no CIDR/URL/IPv6, port 1–65535 |
| DB writes | **Confirmed absent** — `services` is read-only on knowledge DB |
| Application-layer requests | **Confirmed absent** — `grab_banner` only reads, never sends |
| Port-as-proof fallacy | **Avoided** — `unidentified`/`unreachable` never claim a service |
| Honest state model | **Enforced** — three states, no "low" confidence, evidence always shown |

### 1.3 Regression checks (cycles 001–003)
| Item | Status |
|------|--------|
| DB path override — symlink/percent-encoding rejection | ✅ (test_knowledge.DatabasePathTests) |
| DB file permissions 0600 | ✅ (verified manually) |
| IANA cross-origin redirect rejection | ✅ (test_knowledge.IanaCsvTests) |
| Knowledge/profiles terminal escape | ✅ (test_profiles.ProfileCommandTests) |
| EMFILE surfacing (not masked as port state) | ✅ (test_scanners.DescriptorExhaustionProbeTests, test_services.ServiceFlowTests) |
| Full suite (236 tests) | ✅ **All pass** |

---

## 2. Findings

### SEC4-001 — Terminal control-character escape (banner evidence)
- **Component:** `main.py:_run_services` → `_safe_terminal_text` (inherited from cycle 003)
- **Description:** Banner evidence is printed to stdout. A malicious server could send ANSI ESC sequences, NUL, CR, LF, etc. The existing `_TERMINAL_ESCAPES` table (C0 0x00–0x1F, DEL 0x7F, C1 0x80–0x9F) is applied via `str.translate` before printing.
- **Evidence:** Manual probe with banner `evil\x1b[31m\x00test` renders as `evil\x1b[31m\x00test` (hex escapes), no raw ESC/NUL reaches terminal. Test `test_services.ServiceFlowTests.test_control_characters_in_banners_are_escaped` passes.
- **Impact:** Low — prevents terminal title injection, cursor manipulation, or log corruption.
- **Severity:** **P3 (Informational)** — defence-in-depth already in place, verified working.
- **Recommendation:** Keep current escape; consider documenting the escape set in README (already added in 9945498).

### SEC4-002 — Silent peer correctly reported as `unidentified`, not `unreachable` (VAL4-003)
- **Component:** `fingerprint/service.py:grab_banner` → `BannerTimeout`, `identify_service`
- **Description:** A peer that accepts the TCP connection but never sends a banner (and never closes) now raises `BannerTimeout` (subclass of `TimeoutError`). `identify_service` catches this and returns `state="unidentified"` with evidence `"no banner within Xs (read timeout)"`. Previously this could be misclassified as `unreachable`.
- **Evidence:** Loopback test with server that accepts, sends nothing, waits — `BannerTimeout` raised, `identify_service` returns `unidentified`. Test `test_services.GrabBannerLoopbackTests.test_grab_banner_raises_banner_timeout_for_a_silent_peer` and `test_services.IdentifyServiceTests.test_read_timeout_after_connect_stays_unidentified` pass.
- **Impact:** Medium — avoids false "host down / port filtered" conclusion for a live but silent service.
- **Severity:** **P2 (Low)** — correctness improvement, no exploitability.
- **Recommendation:** Keep `BannerTimeout` separation; document in README (done).

### SEC4-003 — Confidence model tightened: "low" removed (VAL4-001)
- **Component:** `fingerprint/service.py:ServiceConfidence`, `ServiceIdentification.__post_init__`
- **Description:** `ServiceConfidence` literal changed from `["high","medium","low"]` to `["high","medium"]`. Model validation rejects `"low"`. Only protocol-specific markers (SSH, TLS, RFB, AMQP) get `high`; characteristic greetings (SMTP, FTP, IMAP, POP3, MySQL) get `medium`.
- **Evidence:** Test `test_services.IdentifyServiceTests.test_confidence_low_is_rejected_by_the_model` passes. No code path produces "low".
- **Impact:** Low — eliminates a misleading confidence tier that could be interpreted as "weak positive".
- **Severity:** **P3 (Informational)** — honest reporting improvement.
- **Recommendation:** Keep two-tier model; if a third tier is needed later, use a distinct name (e.g., "tentative") with explicit criteria.

### SEC4-004 — Evidence always shown; `-v` only adds limitations (VAL4-004)
- **Component:** `CLI/parser.py` (help text), `main.py:_run_services`
- **Description:** Evidence (banner preview, connection result) is printed for every probed port regardless of `-v`. The `-v/--verbose` flag now only adds the static limitations lines ("passive banner only", "missing banner ≠ unused").
- **Evidence:** Manual run without `-v` shows evidence; with `-v` adds limitations. Test `test_services.ServiceFlowTests.test_verbose_shows_limitations` passes.
- **Impact:** Low — improves transparency; operator always sees what was observed.
- **Severity:** **P3 (Informational)** — UX/security hygiene.
- **Recommendation:** Current behaviour is correct.

### SEC4-005 — Passive banner only: no application-layer request sent
- **Component:** `fingerprint/service.py:grab_banner`
- **Description:** `grab_banner` connects and only calls `sock.recv()`; never `sock.send()`. Verified with a loopback server that records whether the client sent data first — it did not.
- **Evidence:** Manual test "Test: grab_banner does not send application data" — `client_sent = False`.
- **Impact:** Medium — ensures HTTP, Redis, etc. correctly appear as `unidentified` (not falsely "no service") and avoids protocol interaction that could be logged by the target.
- **Severity:** **P2 (Low)** — design adherence, no vulnerability.
- **Recommendation:** Document limitation prominently (README updated in 9945498).

### SEC4-006 — Port number never used as proof of service
- **Component:** `fingerprint/service.py:identify_service`
- **Description:** Even on well-known ports (22/SSH, 80/HTTP, 443/HTTPS), a missing or unrecognized banner yields `unidentified`, never the IANA service name. TLS handshake on 443 yields `tls` (not `https`).
- **Evidence:** Manual tests with ports 22, 80, 443 and empty banner — all return `unidentified`, `service=None`.
- **Impact:** Medium — prevents false positives from port-only assumptions.
- **Severity:** **P2 (Low)** — correct by design.
- **Recommendation:** Maintain this invariant; any future active probes must keep evidence separate from port inference.

### SEC4-007 — `unidentified` / `unreachable` never imply "no service"
- **Component:** `fingerprint/service.py:ServiceIdentification`, `main.py:_run_services`
- **Description:** The three-state model (`identified`, `unidentified`, `unreachable`) is enforced by `ServiceIdentification.__post_init__`: non-identified results **cannot** carry a `service` or `confidence`. CLI prints the state label literally ("unidentified", "unreachable").
- **Evidence:** Manual tests for all three states — output shows state label only, no service name. Tests `test_services.ServiceModelTests.test_non_identified_cannot_claim_a_service` and flow tests pass.
- **Impact:** Medium — avoids "absence of evidence = evidence of absence" fallacy.
- **Severity:** **P2 (Low)** — correct by design.
- **Recommendation:** Keep model frozen; any new state must follow same constraint.

### SEC4-008 — Input bounds enforced at parser layer
- **Component:** `CLI/parser.py:_service_timeout`, `_port_list`, `_concurrency`, `_target`
- **Description:** `--timeout` ≤ 30s, `--ports` ≤ 32 (deduplicated), `--concurrency` 1–128, target = IPv4/hostname (no CIDR, URL, IPv6). All bounds tested.
- **Evidence:** Parser tests `test_services.ServiceParserTests` (5 tests) pass; manual verification of each boundary.
- **Impact:** Low — prevents resource exhaustion via oversized parameters.
- **Severity:** **P3 (Informational)** — defence-in-depth.
- **Recommendation:** Current bounds are reasonable; adjust only with capacity testing.

### SEC4-009 — File-descriptor exhaustion surfaced, not masked
- **Component:** `fingerprint/service.py:_FILE_DESCRIPTOR_ERRNOS`, `identify_service`, `main.py:_run_services`
- **Description:** `EMFILE`/`ENFILE` from `grab_banner`/`identify_service` are re-raised (not caught as port state). `_run_services` catches them at submission and worker level, prints actionable error, emits summary, returns exit code 1.
- **Evidence:** Test `test_services.IdentifyServiceTests.test_file_descriptor_exhaustion_is_reraised` and `test_services.ServiceFlowTests.test_file_descriptor_exhaustion_is_actionable` pass. Also covered by pre-existing `test_scanners.DescriptorExhaustionProbeTests`.
- **Impact:** Medium — operator sees scanner limit, not false "all ports unreachable".
- **Severity:** **P2 (Low)** — regression guard from cycle 002, working correctly.
- **Recommendation:** Keep re-raise pattern for any future I/O that can hit FD limits.

### SEC4-010 — Banner read limits prevent memory DoS
- **Component:** `fingerprint/service.py:grab_banner` (`MAX_BANNER_BYTES=4096`, `MAX_BANNER_PREVIEW=120`)
- **Description:** Read loop stops at first `\n`, peer close, `MAX_BANNER_BYTES`, or read timeout. Preview for output truncates at 120 chars with `...`. Verified with 5000-byte banner — read stops at 4096.
- **Evidence:** Test `test_services.GrabBannerLoopbackTests.test_grab_banner_respects_max_bytes` and `test_services.IdentifyServiceTests.test_banner_preview_is_bounded` pass. Manual test confirms 4096-byte cap.
- **Impact:** Low — bounds memory per connection.
- **Severity:** **P3 (Informational)** — appropriate limit.
- **Recommendation:** Keep 4 KiB; if a protocol needs more, add a targeted active probe later.

---

## 3. Summary Table

| ID | Component | Severity | Status |
|----|-----------|----------|--------|
| SEC4-001 | Terminal escape (banner) | P3 | ✅ Mitigated (pre-existing) |
| SEC4-002 | Silent peer → `unidentified` (VAL4-003) | P2 | ✅ Fixed in 9945498 |
| SEC4-003 | Confidence model: no "low" (VAL4-001) | P3 | ✅ Fixed in 9945498 |
| SEC4-004 | Evidence always shown (VAL4-004) | P3 | ✅ Fixed in 9945498 |
| SEC4-005 | Passive only, no app request | P2 | ✅ By design, verified |
| SEC4-006 | Port ≠ proof of service | P2 | ✅ By design, verified |
| SEC4-007 | `unidentified`/`unreachable` ≠ no service | P2 | ✅ By design, verified |
| SEC4-008 | Input bounds at parser | P3 | ✅ Enforced, tested |
| SEC4-009 | EMFILE surfaced, not masked | P2 | ✅ Regression guard OK |
| SEC4-010 | Banner read limits (4 KiB) | P3 | ✅ Enforced, tested |

**No CRITICAL, HIGH, or MEDIUM findings.** All items are P2 (Low) or P3 (Informational) — design adherence, correctness improvements, or defence-in-depth already working.

---

## 4. Previous Mitigations Confirmed Intact (Cycles 001–003)

| Mitigation | Cycle | Verification |
|------------|-------|--------------|
| DB path override — symlink/percent-encoding rejection | 003 | `test_knowledge.DatabasePathTests` (8 tests) ✅ |
| DB file permissions 0600 on create | 003 | Manual `os.stat` → 0o600 ✅ |
| IANA cross-origin redirect rejection | 003 | `test_knowledge.IanaCsvTests.test_fetch_rejects_cross_origin_redirects` ✅ |
| Knowledge/profiles terminal escape (`_safe_terminal_text`) | 003 | `test_profiles.ProfileCommandTests` (2 escape tests) ✅ |
| EMFILE surfacing (discovery/scan) | 002 | `test_scanners.DescriptorExhaustionProbeTests` (5 tests) ✅ |
| Hostname expansion cap (1024) & timeout cap | 002 | `test_hosts.ExpandTargetTests` + `DiscoveryParserTests` ✅ |
| Full test suite (236 tests) | — | **All pass** ✅ |

---

## 5. Verdict

### **APROVADO COM RESSALVAS**

**Rationale:** The `services` increment introduces a well-scoped, evidence-based passive banner identification capability. All security-relevant surfaces have been examined:

- **No new vulnerabilities introduced.** The code follows the project's evidence-over-assumption philosophy: no application requests, no port-as-proof, honest three-state model, explicit limitations on every result.
- **VAL4-001..004 fixes (commit 9945498) improve honesty:** removed misleading "low" confidence, distinguished silent peer from unreachable, made evidence always visible.
- **All regressions from cycles 001–003 hold.** 236 tests pass.
- **Defence-in-depth controls work:** terminal escape, FD exhaustion surfacing, input bounds, banner size limits.

**Ressalvas (items to track in future increments):**
1. **HTTP/HTTPS active probes not yet implemented** — documented limitation; when added, must preserve passive-only guarantee for `services` and keep evidence separate.
2. **`os._exit(130)` on SIGINT** — inherited from earlier cycles; bypasses `atexit`/context managers. SQLite uses journal mode `delete` (crash-safe), but any future DB write path in `services` must flush/close before `os._exit` or avoid that path.
3. **Banner preview 120 chars** — adequate for SSH/TLS/SMTP/etc.; if a protocol puts identifying info past line 1, it won't appear in evidence. Consider a `--full-banner` flag later (with size cap).
4. **IPv6 / CIDR targets** — explicitly rejected today; roadmap item.

---

## 6. Artifacts

- **Report:** `docs/evolution/SECURITY_REVIEW_CYCLE_004.md`
- **Test evidence:** `python3 -m unittest discover tests` → 236 OK
- **Manual verification logs:** included in findings above (loopback probes, parser boundaries, escape rendering)

---

**Auditor sign-off:** Security Auditor (defensive) — 2026-12-01
