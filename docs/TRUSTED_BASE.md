# Trusted Computing Base & Modeling Boundaries (`ContainerdCodeCert v1.0.0`)

This document specifies the exact Trusted Computing Base (TCB), Anti-Goodhart Dual-TCB accounting, zero-residual `rc trust-audit boundary` reconciliation, static scanner falsification controls, and explicit modeling assumptions for `ContainerdCodeCert` targeting **`containerd/containerd v2.4.4`** (`575b6ec1f834632945ce544c157809932e75af95`).

---

## 1. Anti-Goodhart Dual-TCB Accounting (Frozen Post-Build Ground Truth)

To prevent vendored proof libraries from artificially diluting the human-audited specification ratio, `scripts/trust_audit.py` enforces the `<= 5.0%` Tier-1 specification ceiling strictly over the **4-strata project-owned denominator (`5,299` LOC)**, completely excluding Stratum 5 (`lean/Vendor/ConstellationCoreSingle.lean`). Both partitions are reported verbatim from `artifacts/trust_boundary_report.json`:

| Stratum | Scope | Files | Stripped LOC | Owned % | Full-Repo % |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **1. Tier-1 Security Spec** | `lean/ContainerdCodeCert/Spec/SecuritySpec.lean` | `1` | `38` | **`0.7171%`** | `0.4392%` |
| **2. Tier-2 Models** | `lean/ContainerdCodeCert/Spec/{ImageRegistry,UnpackArchive,OciIsolation}Spec.lean` | `3` | `320` | `6.0389%` | `3.6986%` |
| **3. Disjoint Lean Proofs** | `Proofs/` (`696`), `BugInjection/` (`543`), `Challenge` (`60`), `VerifyAxioms` (`114`), `EmitGoldenVectors` (`265`), `ContainerdCodeCert` (`10`) | `48` | `1,688` | `31.8551%` | `19.5099%` |
| **4. Safe Host Harness** | Pure-Go `harness/` (`1,394`, `0 unsafe`/`C`) + Python `scripts/` & `tests/` (`1,859`, `0 eval`/`exec`/`ctypes`) | `13` | `3,253` | `61.3889%` | `37.5982%` |
| **Project-Owned Total** | **4-Strata Anti-Goodhart Denominator (`partition_sum_exact: true`)** | **`65`** | **`5,299`** | **`100.0000%`** | `61.2460%` |
| **5. Vendored Canon** | `lean/Vendor/ConstellationCoreSingle.lean` (`v1.4.0`, `4,077` raw lines, verbatim) | `1` | `3,353` | *(excluded)* | `38.7540%` |
| **Full-Repo Total** | **5-Strata Complete Repository Sum** | **`66`** | **`8,652`** | — | **`100.0000%`** |

### Per-Module Tier-1 & Tier-2 Breakdown (`artifacts/trust_boundary_report.json["per_file"]`)

| Module Path | Stratum | Stripped LOC | Raw Lines | Public Thms | Private Thms |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `lean/ContainerdCodeCert/Spec/SecuritySpec.lean` | Tier-1 Spec | `38` | `62` | `0` | `0` |
| `lean/ContainerdCodeCert/Spec/ImageRegistrySpec.lean` | Tier-2 Model | `137` | `181` | `0` | `0` |
| `lean/ContainerdCodeCert/Spec/UnpackArchiveSpec.lean` | Tier-2 Model | `65` | `95` | `0` | `0` |
| `lean/ContainerdCodeCert/Spec/OciIsolationSpec.lean` | Tier-2 Model | `118` | `167` | `0` | `0` |
| `lean/ContainerdCodeCert/Proofs/ImageRegistryProofs.lean` | Disjoint Proof | `206` | `244` | `23` | `2` |
| `lean/ContainerdCodeCert/Proofs/UnpackArchiveProofs.lean` | Disjoint Proof | `123` | `143` | `12` | `1` |
| `lean/ContainerdCodeCert/Proofs/OciIsolationProofs.lean` | Disjoint Proof | `303` | `350` | `26` | `8` |
| `lean/ContainerdCodeCert/Proofs/CompositionProofs.lean` | Disjoint Proof | `64` | `70` | `1` | `0` |
| `lean/ContainerdCodeCert/BugInjection/**` (`40` files) | Disjoint Proof | `543` | `755` | `51` | `0` |
| `lean/Vendor/ConstellationCoreSingle.lean` | Vendored Canon | `3,353` | `4,077` | `193` | `35` |

---

## 2. Exact Zero-Residual Reconciliation With `rc trust-audit boundary`

`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg` scans Lean (`53` files) and Python (`7` files), omitting Go (`6` files under `harness/`) and triple-quoted non-blank Python docstring lines:

- `rc trust-audit boundary` `machine_verified_loc` = **`5,399`** (`38 + 320 + 1,688 + 3,353 = 5,399`, **`0` Lean LOC delta**)
- `rc trust-audit boundary` `safe_host_loc` = **`1,838`** (`1,859` Python LOC − `21` non-blank docstring lines = `1,838`, **`0` Python LOC delta**)
- `rc trust-audit boundary` `total_loc` = **`7,237`** (`beta_audit = 0.0000%`, `sorry_count = 0`, `critical_lean_hole_count = 0`, `PASS_BOUNDARY_WITHIN_BUDGET`)
- **Exact Zero-Residual Bridge:** `7,237 (rc) + 21 (Python docstrings) + 1,394 (Pure-Go harness) = 8,652 == full_repo_total_loc` (`0` residual).

---

## 3. Literal-Aware Static Scanners & Hard-Negative Self-Tests (`10/10`)

`scripts/trust_audit.py` scans every tracked Lean, Go, and Python source file with zero file exemptions:

1. **Go Lexer (`strip_go_comments` / `scan_go_forbidden`):** Tracks `"..."`, raw backtick `` `...` ``, rune `'...'`, `//`, and `/* ... */` comments before flagging `"unsafe"`, `"C"` (cgo), compact/backtick imports, and `//go:linkname`.
2. **Lean Lexer (`strip_lean_comments_and_strings` / `scan_lean_forbidden`):** Strips `--` and nested `/- ... -/` while preserving string literals and single-line character literals strictly when not preceded by identifier characters (never letting primed identifiers like `s'` blank trailing code), flagging `sorry`, `sorryAx`, `admit`, `native_decide`, `grind`, `unsafe`, `partial`, `implemented_by`, `extern`, and `axiom`.
3. **Zero-Exemption Python Lexer (`scan_python_forbidden`):** Stdlib `tokenize.generate_tokens` pass skipping `STRING`/`COMMENT` tokens and flagging `eval(`, `exec(`, `__import__(`, and `ctypes` across all `.py` files (including `scripts/trust_audit.py` itself).
4. **Hard-Negative Self-Tests (`python -m scripts.trust_audit self-test`, `10/10` pass):** `reject_unsafe_after_slash_star_string_literal`, `reject_compact_go_unsafe_and_cgo_import`, `accept_clean_go_with_comment_and_string_mentions`, `reject_compile_error_mirage`, `reject_silent_pass_mirage`, `reject_lean_sorry_after_dash_dash_string_literal`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_python_eval_after_string_literal`, and `anti_goodhart_vendor_excluded`.

---

## 4. Palomar Multi-Kernel & Axiom Footprint

- **Palomar 5/5 Kernels (`KERNEL_PARANOID`):** `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron`.
- **Project-Owned Public Axiom Split (`113` theorems in `lean/VerifyAxioms.lean`):** **`104`** literally zero-axiom (`[]`) + **`9`** `[propext]` (`h3_contentCopyLimitedBytes_le_rem_succ`, `h5_archiveJsonAdmit_sound`, `h5_archiveJsonAdmit_rejects_over_20mib`, `h9_userFileAdmit_sound`, `h9_userFileAdmit_rejects_over_10mib`, `m1_identValidate_all_allowed`, `m1_identValidate_rejects_slash_in_bytes`, `m1_identValidate_sound`, `master_containerd_v244_pull_and_isolation_safe`). **`0 Classical.choice`**, **`0 Quot.sound`**, **`0 sorryAx`**, **`0 native_decide`**.
- **Challenge Surface (`lean/Challenge.lean`):** `59` theorems pinned `1:1` with `comparator.json` (`52 [] + 7 [propext]`), covering every Tier-1 security predicate and all 13 disproofs.
- **Negative Controls (`lean/neg/neg_01..neg_10.lean`):** `10/10` lowercase NTFS-safe controls fail closed (`rc = 1`) on ground `by decide` kernel refutation.

---

## 5. Modeling Boundaries & Explicit Assumptions

1. **Lean-to-Go Refinement Boundary:** Pure-`Init` Lean `4.37.0` proves security invariants over mathematical abstractions of `containerd v2.4.4` (`ImageRegistrySpec`, `UnpackArchiveSpec`, `OciIsolationSpec`). Fidelity between Lean models and compiled Go binaries is empirically locked by **`176/176`** live dual-layer Pure-Go (`CGO_ENABLED=0`) parity vectors (`138` exported Layer-1A + `38` in-package white-box Layer-1B, `Pearson r = 1.0`, `0` inline re-implementations) and **`13/13`** isolated `TemporaryDirectory()` CVE-reintroduction witnesses (`PASS_BUG_CAUGHT`, `live_repo_unchanged: true`), rather than a mechanized Go-to-Lean compiler extraction proof.
2. **Cross-Platform Pure-Go Verification Scope:** All `13` verified targets (`H1–H10`, `M1–M3`) execute natively under `CGO_ENABLED=0` on both `windows/amd64` and `linux/amd64`. Linux-only kernel syscalls (e.g., `cgroups v2`, `seccomp` BPF loading, `overlayfs` mount syscalls, and Linux-only CRI checkpoint/CRIU integration) are explicitly outside this Pure-Go cross-platform campaign scope.
3. **White-Box TempDir Injection (`H4`, `H5`, `M2`, `M3`):** Four unexported `containerd` entrypoints (`dockerFetcher.Fetch` / `matchingRegistryHost` / `equalASCIIFold`, `archive.onUntarJSON`, `unpack.layerSnapshotLabels`, and `metadata.gcContext.scanRoots`) live in internal package scopes. Their `//go:build containerd_whitebox` tests under `harness/whitebox/` are injected strictly into disposable `TemporaryDirectory()` copies of `third_party/containerd/` (`try/finally` cleanup on standalone runs; `third_party/containerd/` remains byte-identical across all pinned files).
4. **Metadata GC `scanRoots` Lease Expiration & RFC3339 1-Second Boundary (`M3`):** `core/metadata/gc.go:570–585` (`gcContext.scanRoots`) parses `containerd.io/gc.expire` in RFC3339 1-second resolution and skips a lease iff `expThreshold.After(exp)` where `expThreshold := time.Now()`. `metadata_gc_whitebox_test.go` invokes live `c.scanRoots(ctx, tx, nc)` over real BoltDB `v1/<ns>/leases/<id>/labels` buckets for all `12` `M3` vectors (deleting the lease bucket from BoltDB for `revoked = true` rather than short-circuiting in Go). Discrete ticks scale at `5s` relative to the wall-clock RFC3339 second anchor (`time.Now().UTC().Truncate(time.Second)`, ensured `>= 2ms` past `.000000000s`), so inside tick `nowTick == grantTick + ttl`, `time.Now()` naturally satisfies `After(exp)` matching `ConstellationCore.Consensus.leaseActive` (`now < grantTick + ttl`); at the exact single-nanosecond `.000000000s` tie (`time.Now() == exp`), `time.Time.After` retains the lease for that nanosecond.
5. **OCI `WithUser` Single-Field & `/etc/passwd` Scope (`H8`):** `OciIsolationSpec.lean` models a single parsed user/group numeric or username field (`CdParsedInt`: `validNonNeg`, `validNeg`, `errRange`, `nonNumeric`), matching `WithUser`'s `minUserID..maxUserID` and `strconv.ErrRange` guard on the primary UID field (and symmetrically on the GID field in `uid:gid` specs in `pkg/oci/spec_opts.go`). Non-numeric entries (`nonNumeric`) model username resolution assuming the username exists in the container rootfs `/etc/passwd` (verified live on real temp rootfs `/etc/passwd` entries including numeric overflow usernames `"99999999999999999999"` and `"18446744073709551616"` in `harness/golden_vectors_parity_test.go`).
6. **External URL Fetch Proxy Isolation (`H4`):** `run_go_witness.py` clears `HTTP_PROXY`/`HTTPS_PROXY` and sets `NO_PROXY=127.0.0.1,localhost`, and `docker_fetcher_whitebox_test.go` wires `customDescriptorURLClient: srv.Client()` so loopback `httptest.NewServer` requests test live header stripping deterministically offline without workstation proxy interference.
7. **External Trusted Tools:** Lean `4.37.0` kernel, the 4 external Palomar checkers (`leanchecker`, `nanoda_bin`, `con-leche`, `con-ron`), Go `1.27.4` compiler (`CGO_ENABLED=0`), `bbolt v1.5.0`, and standard OS/Python runtime libraries are part of the standard external execution TCB.
