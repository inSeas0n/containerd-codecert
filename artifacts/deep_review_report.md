# Independent Blind Deep Review Report — `ContainerdCodeCert v1.0.0` (Pass-2 Re-Verification)

**Target Repository:** `containerd-codecert` (`v1.0.0`)  
**Pinned Upstream:** `containerd/containerd v2.4.4` (commit `575b6ec1f834632945ce544c157809932e75af95`, `Apache-2.0`)  
**Review Mode:** Adversarial, independent, strictly read-only source, proof, harness, artifact, and TCB audit (Pass 1 → Remediation → Pass 2)  

---

## Verdict

**`APPROVE`**

All **4 High** (`H1`–`H4`), **4 Medium** (`M1`–`M4`), and **1 Low** (`L1`) findings raised in Pass 1 have been verified directly on disk as cleanly and completely remediated, with zero regressions introduced across the Lean `4.37.0` proof tower, the dual-layer Pure-Go harness, the 13 isolated `TemporaryDirectory()` CVE-reintroduction witnesses, the Dual-TCB boundary accounting, or the metadata/CI surface.

---

## Executive Summary

| Audit Dimension | Pass-1 Status | Pass-2 Status | Verified Ground Truth |
| :--- | :---: | :---: | :--- |
| **Zero-Choice Lean & Axiom Pins** | PASS | **PASS** | `113/113` public project theorems pinned 1:1 in `lean/VerifyAxioms.lean` (`104 [] + 9 [propext]`, `0` missing, `0` extra); `59/59` `lean/Challenge.lean` pins (`52 [] + 7 [propext]`) match `comparator.json` & `comparator/containerd.json` 1:1; `0` `Classical.choice`/`Quot.sound`/`sorryAx`/`native_decide`. |
| **Tier-1 Completeness & Disproof Fidelity** | FAIL | **PASS** | All `13/13` Tier-1 predicates in `SecuritySpec.lean` (including `IdentifierSafe` via `m1_identValidate_sound`) are proved sound and universally composed in `CompositionProofs.lean` (`0` hardcoded constants); `H1` and `H6` disproofs use genuine operational reverted `TransSys` state machines (`CdWalkStepReverted`, `CdUnpackStepReverted`). |
| **Model-to-Code Fidelity (`third_party/containerd`)** | PARTIAL | **PASS** | `M3` now mutates and tests live `gcContext.scanRoots` (`core/metadata/gc.go:576`) over real BoltDB lease buckets (`0` inline short-circuits, `0` `+ 1ns` fudge); `H7` `cdWhiteoutTargetSafe` rejects `""` and `"."` matching `validateWhiteout`; `H8/Witness.lean` aligns `.validNeg => true` with `patches/H8_...diff` and documents single-field/`/etc/passwd` scope honestly in `docs/TRUSTED_BASE.md` §5.5. |
| **Live Pure-Go Parity & CVE-Reintro Harness** | FAIL | **PASS** | `176/176` exact live parity (`138` Layer-1A + `38` Layer-1B, `Pearson r = 1.0`, `EmitGoldenVectors.lean --stdout` byte-identical, `0` inline re-implementations, `0` `"unsafe"`/`"C"`/`//go:linkname`); `13/13 PASS_BUG_CAUGHT` (`live_repo_unchanged: true`) with non-short-circuiting `t.Errorf` proving every secondary hunk and paired CVE (`H6` `unpacks=2`, `H8` `ErrRange`, `H10` CRI prefix, `M1` 77-byte length, `M2` hunk 2 UID/GID strip, `M3` boundary & past-expired). |
| **Dual-TCB, Pins, Hygiene & CI Readiness** | FAIL | **PASS** | `38 / 5,299` owned Tier-1 LOC (**`0.7171% <= 5.0%`**, ex-`Vendor/` `3,353` LOC; full `8,652` LOC; exact `rc` bridge `7,237 + 21 + 1,394 = 8,652`, `0` diff vs. `artifacts/trust_boundary_report.json`); `SHA256SUMS.txt` verified (`154/154`, `0` mismatches); `S3`/`S4` `ghsa_id: null` with canonical regex enforcement; `0` CRLF, `0` path leaks, `0` unshipped slugs, `0` stale metrics across all docs, SVGs, metadata, and `.github/workflows/ci.yml`. |

---

## Soundness & Model-to-Code Fidelity Audit

1. **All `13/13` Tier-1 Security Predicates Proved Sound & Universally Composed:**
   - `lean/ContainerdCodeCert/Spec/SecuritySpec.lean` (`38` stripped LOC) defines 13 independent security predicates without invoking any Tier-2 function.
   - Pass-1 finding `H2` (`IdentifierSafe` orphaned) is fully closed: `OciIsolationSpec.lean` defines computable `cdEndsNonSep`, `cdNoEdgeSep`, and `cdNoDoubleSep`; `OciIsolationProofs.lean` proves `m1_identValidate_sound` universally linking `cdIdentValidate bs = true` to `IdentifierSafe bs.length (checkAll cdIsIdentAllowed bs) (cdNoEdgeSep bs) (cdNoDoubleSep false bs)`; and `BugInjection/Mutants/M1/Disproof.lean` evaluates those computed predicates on `witnessTraversal`.
   - `Proofs/CompositionProofs.lean` (`master_containerd_v244_pull_and_isolation_safe`) now universally quantifies and composes **all 13/13** invariants (`H1`–`H10`, `M1`–`M3`) with zero hardcoded constants.
2. **Operational Reverted `TransSys` Disproofs (`H1`, `H6`):**
   - Pass-1 finding `H3` is closed: `BugInjection/Historical/H1/{Witness,Disproof}.lean` defines `CdWalkStepReverted` / `cdWalkSysReverted` and proves reachability violation of `s.refs ≤ CD_MAX_REFERENCES`.
   - `BugInjection/Historical/H6/{Witness,Disproof}.lean` defines `CdUnpackStepReverted` / `cdUnpackSysReverted` and proves reachability violation of `UnpackBoundedUnique s.refs s.unpacksForConfig` for BOTH multi-config amplification (`refs = 0 + 201 + 100 * 100 = 10201 > 10000`) and duplicate shared-config unpack (`unpacksForConfig = 0 + 1 + 1 = 2 > 1`).
3. **Whiteout Confinement & Opaque Deduplication (`H7`):**
   - Pass-1 finding `M2` is closed: `UnpackArchiveSpec.lean` adds `cdOpaqueWalksAfter`, `cdOpaqueWalkBoundedCheck`, and `cdIsNonDotBase` (rejecting `""` and `"."` in `cdWhiteoutTargetSafe`, matching `third_party/containerd/pkg/archive/tar.go:809–829`). `UnpackArchiveProofs.lean` proves `h7_opaqueWalksAfter_reachable`, `h7_opaqueWalksAfter_bounded`, `h7_whiteoutTargetSafe_rejects_dot`, and `h7_whiteoutTargetSafe_rejects_empty`. `H7/NonVacuity.lean` and `EmitGoldenVectors.lean` invoke `UnpackArchiveSpec` directly.
4. **Metadata GC Lease Expiration (`M3`) & OCI `WithUser` (`H8`):**
   - Pass-1 finding `H1` is closed on both patch and spec-anchor fidelity: `patches/M3_mutant_gc_lease_expiration.diff` mutates `third_party/containerd/core/metadata/gc.go:576` (`else if false && expThreshold.After(exp)` in `gcContext.scanRoots`), matching `ConstellationCore.Consensus.leaseActive`.
   - Pass-1 finding `M4` (`H8` scope) is closed: `H8/Witness.lean` aligns `.validNeg => true` with `patches/H8_...diff`, and `docs/TRUSTED_BASE.md` §5.5 explicitly documents single-field and `/etc/passwd`-existence modeling boundaries.

---

## Harness & CVE-Reintro Audit

- **Zero Inline Re-Implementations & Genuine Live BoltDB `scanRoots` (`M3`):**
  - `harness/whitebox/metadata_gc_whitebox_test.go` (`evalGcLeaseKeep`) opens a real BoltDB `v1/default/leases/lease-1/labels` hierarchy and executes live `c.scanRoots(context.Background(), tx, nc)` for all 12 `M3` vectors — including `revoked = true` (which deletes `lease-1` via `lbkt.DeleteBucket` before scanning, eliminating the prior inline `if revoked { return 0 }` short-circuit) and eliminating the `+ time.Nanosecond` offset (scaling discrete ticks at `5s` relative to the live RFC3339 wall-clock anchor with `>= 2ms` elapsed).
- **176/176 Dual-Layer Parity (`138` Layer-1A + `38` Layer-1B, `r = 1.0`):**
  - Independently ran `EmitGoldenVectors.lean --stdout`: `rc = 0`, byte-identical to `artifacts/golden_vectors.json` (`176` vectors, including the new `.` and `""` reject vectors in `vecsH7`). `harness/golden_vectors_parity_test.go` asserts `len(rows) == 138`.
  - Verified zero `"unsafe"`, zero `"C"`, and zero `//go:linkname` across all 6 Go files in `harness/`.
- **Non-Short-Circuiting Multi-Clause Reintroduction Evidence (`13/13 PASS_BUG_CAUGHT`):**
  - Pass-1 finding `M3` is closed: directly verified in `artifacts/cve_reintro_report.json` and `artifacts/rc_cve_reintro_receipt.json` (`live_repo_unchanged: true`, `0` compile-error or silent-pass mirages) that every multi-clause target executes and triggers ALL mutated hunks and paired CVEs:
    - `H6`: hunk 1 (`ErrResourceExhausted` missing) **and** hunk 2 (`got unpacks=2 err=<nil>`).
    - `H8`: Clause 1 (`CVE-2024-40635`: `4294967296:1000 wrapping to UID=0`) **and** Clause 2 (`CVE-2026-46680`: `ErrRange numeric user evaded runAsNonRoot -> UID=0`).
    - `H10`: both `containerd.io/gc.root` **and** `io.cri-containerd.*`.
    - `M1`: both `'../escape'` **and** `77-byte identifier`.
    - `M2`: hunk 1 (`labels.Validate` 4100-byte bypass) **and** hunk 2 (`layerSnapshotLabels` retaining both `LabelSnapshotUIDMapping` and `LabelSnapshotGIDMapping`).
    - `M3`: both boundary (`now=160`) **and** past-expired (`now=161`) retained by `scanRoots`.

---

## Dual-TCB & Metadata Consistency Audit

- **Anti-Goodhart Dual-TCB (`scripts/trust_audit.py` live vs. `artifacts/trust_boundary_report.json`):**
  - Zero diff between live `audit_boundary` and saved `artifacts/trust_boundary_report.json`; `10/10` hard-negative scanner self-tests passing.
  - Project-owned 4-strata denominator: **`38 / 5,299` LOC (`0.7171% <= 5.0%`)**, excluding `3,353` stripped (`4,077` raw) LOC of verbatim `lean/Vendor/ConstellationCoreSingle.lean` (`v1.4.0`, `SHA-256: 7cff7b5aa04aeda8a9879a4b6f2dfd53acd5d7cc4a79c8c634dce6f159ba145d`).
  - Exact zero-residual `rc` bridge: `7,237 (rc) + 21 (Python docstrings) + 1,394 (Pure-Go harness) = 8,652 == full_repo_total_loc`.
- **Integrity, Exports, CI & Hygiene:**
  - `SHA256SUMS.txt` verified on disk: `154/154` entries match (`0` missing, `0` mismatches).
  - `comparator.json == comparator/containerd.json` (`59/59` theorems matching `lean/Challenge.lean`, `10/10` `file_sha256` exact); `artifacts/upstream_pin.json` (`19/19` files at `575b6ec1` exact); `artifacts/live_audit_report.json` matches live `run_live_audit` (`14/14` probes, `CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched: false`).
  - `artifacts/codecert_bench_seeds.json`: `S3` and `S4` set `"ghsa_id": null` (canonical `GHSA-*` regex and core-GHSA disjointness checks enforced in `scripts/export_artifacts.py` and `tests/test_containerd.py`).
  - `artifacts/hf_bug_injection_export.json`: `H8` cleanly separates `"companion_commit": null` and `"companion_advisory": "CVE-2026-46680"`.
  - `artifacts/rc_cve_reintro_receipt.json`: `H7` `stdout_tail` cleanly redacted (`GetFileAttributesEx <TempDir> The system cannot find the file specified.`, zero clipped prefix).
  - Numeric & prose consistency sweep across `README.md` (including corrected per-row `ConstellationCore v1.4.0` pillar attributions), `docs/REPORT.md`, `docs/TRUSTED_BASE.md`, `AGENTS.md`, `llms.txt` (`2,417 B <= 2,560 B`), `CITATION.cff`, `.zenodo.json`, `codemeta.json`, `formalization.yaml`, `assets/hero-{light,dark}.svg`, `.github/workflows/ci.yml`, and `lean/EmitGoldenVectors.lean:3`: **zero stale metrics**, **`0` CRLF files**, **`0` workstation path leaks**, and **`0` unshipped/embargoed repo slug leaks**.

---

## Concrete Findings

### Critical

*(None.)*

### High

*(None — all 4 Pass-1 High findings `H1`–`H4` verified resolved.)*

### Medium

*(None — all 4 Pass-1 Medium findings `M1`–`M4` verified resolved.)*

### Low

*(None — Pass-1 Low finding `L1` verified resolved.)*

### Note

#### [N1] Pass-1 Finding Disposition Summary (9/9 Closed)
- **`H1` (Resolved):** `M3` rewritten to live `gcContext.scanRoots` over real BoltDB lease buckets (`0` inline short-circuits, `0` `+ 1ns` fudge, `core/metadata/gc.go:576` mutated and verified on boundary + past-expired clauses).
- **`H2` (Resolved):** Universal Tier-1 soundness `m1_identValidate_sound` targeting `IdentifierSafe` proved and axiom-pinned (`VerifyAxioms.lean`, `Challenge.lean`, `comparator.json`, `formalization.yaml`), with `M1/Disproof.lean` using computed `cdNoEdgeSep`/`cdNoDoubleSep`.
- **`H3` (Resolved):** Operational reverted `TransSys` state machines (`CdWalkStepReverted`, `CdUnpackStepReverted`) prove reachability violations in `H1` and `H6`; `patches/H6_...diff` reverts both `admit` and `unpackedLayers` dedup with both clauses verified live.
- **`H4` (Resolved):** LF-normalized `SHA256SUMS.txt` generated and verified (`154/154`, `0` mismatches); refresh once `artifacts/deep_review_report.md` and final gate receipts are written prior to commit.
- **`M1` (Resolved):** Synthetic GHSA suffixes removed (`S3`/`S4` `"ghsa_id": null`) with canonical GHSA regex + disjointness assertions enforced.
- **`M2` (Resolved):** `cdOpaqueWalksAfter`/`cdOpaqueWalkBoundedCheck`/`cdIsNonDotBase` added to `UnpackArchiveSpec.lean` with reachability/rejection proofs, wired into `H7/NonVacuity.lean` and `EmitGoldenVectors.lean` (`176/176` parity).
- **`M3` (Resolved):** Multi-clause witnesses (`H6`, `H8`, `H10`, `M1`, `M2`, `M3`) converted to `t.Errorf`, confirming every mutated hunk and paired CVE executes and reports live `WITNESS_*` evidence.
- **`M4` (Resolved):** `CompositionProofs.lean` universally composes all `13/13` invariants (`0` hardcoded constants); `README.md` pillar column matches actual module imports; `H8/Witness.lean` and `docs/TRUSTED_BASE.md` §5.5 aligned.
- **`L1` (Resolved):** `EmitGoldenVectors.lean:3` updated to `176`, `H8` `companion_commit: null` / `companion_advisory: "CVE-2026-46680"`, `rc_cve_reintro_receipt.json` `H7` redaction cleaned, and all frozen metrics synchronized across every artifact.

#### [N2] Minor Non-Blocking Cosmetic Remark
- `lean/ContainerdCodeCert/Spec/OciIsolationSpec.lean:13` module header comment still reads ``(`isExpiredImage` / lease `expThreshold.After(exp)`)`` (harmless doc-comment reference; all normative proofs, patches, whitebox tests, `README.md`, `REPORT.md`, `TRUSTED_BASE.md`, and `formalization.yaml` accurately reference `scanRoots`).
