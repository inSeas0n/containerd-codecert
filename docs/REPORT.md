# ContainerdCodeCert Technical Verification Report (`containerd/containerd v2.4.4`)

**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID `0009-0007-1081-324X`)  
**Target Pin:** `containerd/containerd` tag **`v2.4.4`** (commit `575b6ec1f834632945ce544c157809932e75af95`, `Apache-2.0`)  
**Proof Assistant & Canon:** Pure-`Init` Lean `4.37.0` + vendored `ConstellationCore v1.4.0` (`ByteSec`, `MemLayout`, `Protocol`, `Consensus`, `CertComb`, `SHA-256: 7cff7b5aa04aeda8a9879a4b6f2dfd53acd5d7cc4a79c8c634dce6f159ba145d`)  
**Verification Verdict:** **`PASS_ALL_BUGS_CAUGHT`** (`13/13` isolated TempDir CVE-reintro, `176/176` live Pure-Go parity `r = 1.0`, `5/5` Palomar kernels `KERNEL_PARANOID`, `0.7171%` project-owned Tier-1 TCB, `CLEAR_PUBLIC_PATCHED_UPSTREAM`)

---

## 1. Executive Summary

`containerd` is the CNCF Graduated container runtime daemon underpinning Kubernetes node container execution [4]. Its untrusted-input security boundary spans three high-risk planes: (i) OCI image pull, manifest graph traversal, content-store streaming, cross-origin HTTP descriptor fetching, and archive import [2, 3]; (ii) concurrent layer unpacking and tar whiteout extraction; and (iii) OCI runtime specification construction (`UID`/`GID` parsing, `/etc/group` and `/etc/passwd` reads, reserved containerd/CRI label filtering, filesystem-safe identifier validation, and BoltDB garbage-collection lease liveness) [5, 6].

`ContainerdCodeCert v1.0.0` formally verifies **`10` historical `containerd/containerd` CVEs (`H1–H10`, `2023–2026`, including the December 22, 2026 `v2.4.4` security release)** and **`3` core isolation/metadata mutants (`M1–M3`)** in Pure-`Init` Lean `4.37.0` [1], directly consuming **`5` pillars** of vendored **`ConstellationCore v1.4.0`** (`ByteSec`, `MemLayout`, `Protocol`, `Consensus`, `CertComb`) with zero duplicate canon symbols (`rc trust-audit reuse-audit`: `PIN_VERIFIED`, `duplicate_candidate_count = 0`) and zero vacuous theorems (`rc trust-audit mutant-audit`: `0` vacuities):

- **Zero-Choice Lean `4.37.0` Proof Tower:** **`113`** public project-owned theorems (**`104`** zero-axiom `[]` + **`9`** `[propext]`, `124` owned total with `11` private lemmas, `352` repo-wide declarations including vendored `ConstellationCore v1.4.0`), with `0` Mathlib, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, and `0 native_decide`.
- **Palomar `5/5` Multi-Kernel Replay:** **`59`** headline theorems in `lean/Challenge.lean` (`52 [] + 7 [propext]`, pinned `1:1` with `comparator.json`) independently re-checked by `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, and `con-ron` (`KERNEL_PARANOID`), complemented by `10/10` failing lowercase negative controls (`lean/neg/neg_01..neg_10.lean`, `rc = 1`).
- **Dual-Layer Live Pure-Go Parity (`CGO_ENABLED=0`):** **`176/176`** exact Lean-vs-Go parity (`138` exported Layer-1A + `38` white-box TempDir Layer-1B; `Pearson r = 1.0`, integer gate `20 * 176 >= 17 * 176`, `0` inline re-implementations).
- **Isolated `TemporaryDirectory()` CVE Reintroduction:** **`13/13 PASS_BUG_CAUGHT`** confirmed independently by both `scripts/run_cve_reintro.py` and `rc trust-audit cve-reintro` (`0` silent-pass mirages, `0` compile-error mirages, `live_repo_unchanged: true`, with non-short-circuiting multi-clause assertions verifying every mutated hunk and paired CVE).
- **Anti-Goodhart Dual-TCB:** Project-owned Tier-1 specification (`lean/ContainerdCodeCert/Spec/SecuritySpec.lean`) is **`38 / 5,299` LOC (`0.7171% <= 5.0%`)** excluding vendored canon (`3,353` stripped / `4,077` raw LOC), with exact zero-residual `rc trust-audit boundary` reconciliation (`7,237 + 21 + 1,394 = 8,652`).

---

## 2. Historical CVE & Isolation Verification Matrix (`H1–H10`, `M1–M3`)

| ID | Advisory / Target | `v2.4.4` Runtime Anchor | Formal Specification & Soundness Law | Reverted Disproof & Go Witness Token |
| :--- | :--- | :--- | :--- | :--- |
| **`H1`** | `CVE-2026-53493` (`GHSA-pg57-6jwg-q645`, `v2.4.2`) | `core/images/handlers.go` (`Walk`, `Dispatch`, `MaxReferences=10000`) | `h1_walkSys_all_reachable_bounded` & `h1_walkSys_refs_monotone` (`Protocol.TransSys`) | `h1_reverted_violates_spec` / `WITNESS_H1_OCI_GRAPH_AMPLIFICATION_UNBOUNDED` |
| **`H2`** | `CVE-2026-95839` (`GHSA-vwhp-8p66-mq4f`, `v2.4.2`) | `core/images/handlers.go` (`SetChildrenMappedLabels`) | `h2_referrerLabelAdmit_sound` (`ByteSec.sliceInBounds_sound`, `len >= 12`) | `h2_reverted_violates_spec` + `h2_reverted_violates_length_clause` / `WITNESS_H2_MALFORMED_DIGEST_SLICE_PANIC` |
| **`H3`** | `CVE-2026-154489` (`GHSA-hc94-p972-ch66`, `v2.4.2`) | `core/content/helpers.go` (`Copy`, `LimitReader(r, rem+1)`) | `h3_contentCopyAdmit_sound` & `h3_contentCopyLimitedBytes_le_rem_succ` [2] | `h3_reverted_violates_spec` / `WITNESS_H3_UNBOUNDED_LAYER_STREAM_COMMIT` |
| **`H4`** | `CVE-2026-53490` (`GHSA-f8w3-6xjc-xvf6`, `v2.4.4`) | `core/remotes/docker/fetcher.go` (`equalASCIIFold`, `stripSensitiveHeadersForExternalURLs`) | `h4_prepareExternalHeaders_sound` & `h4_equalAsciiFold_rejects_kelvin_spoof` [2, 3] | `h4_reverted_violates_spec` + `h4_reverted_violates_cookie_clause` / `WITNESS_H4_CROSS_ORIGIN_TOKEN_REFLECTION` |
| **`H5`** | `CVE-2023-25153` (`GHSA-259w-8hf6-59c2`, `v1.6.18`) | `core/images/archive/importer.go` (`onUntarJSON`, `jsonLimit=20 MiB`) | `h5_archiveJsonAdmit_sound` & `h5_archiveJsonReadCap_bounded` (`MemLayout.mulFitsBound`) | `h5_reverted_violates_spec` / `WITNESS_H5_ARCHIVE_JSON_UNBOUNDED_READ` |
| **`H6`** | `CVE-2026-156994` (`GHSA-pg7v-24wh-2qrv`, `v2.4.4`) | `core/unpack/unpacker.go` (`admit`, `unpackedLayers`) | `h6_unpackSys_all_reachable_safe` & `h6_unpackSys_refs_monotone` (`Protocol.TransSys`) | `h6_reverted_violates_spec` + `h6_reverted_violates_unique_unpack_clause` / `WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS` |
| **`H7`** | `CVE-2026-95838` (`GHSA-rp3h-jf77-q9p4`, `v2.3.5`) | `pkg/archive/tar.go` (`opaqueDirs`, `validateWhiteout`) | `h7_opaqueSys_all_reachable_bounded`, `h7_opaqueWalksAfter_bounded` & `h7_whiteoutTargetSafe_confined` (`ByteSec.confinedUnderRoot`) | `h7_reverted_violates_spec` / `WITNESS_H7_REPEATED_OPAQUE_WHITEOUT_REWALK` |
| **`H8`** | `CVE-2024-40635` & `CVE-2026-46680` (`v2.0.4`/`v2.3.1`) | `pkg/oci/spec_opts.go` (`WithUser`, `MaxInt32`, `ErrRange`) | `h8_withUserAdmit_sound` & `h8_resolveUserField_errRange_rejects` [5] | `h8_reverted_violates_spec` + `h8_reverted_violates_errRange_clause` / `WITNESS_H8_UID_OVERFLOW_RUNASNONROOT_EVASION` |
| **`H9`** | `CVE-2026-47262` (`GHSA-jpcc-p29g-p8mq`, `v2.3.2`) | `pkg/oci/spec_opts.go` (`wrapUserFile`, `maxUserFileBytes=10 MiB`) | `h9_userFileAdmit_sound` & `h9_userFileAdmit_rejects_over_10mib` (`MemLayout.mulFitsBound`) | `h9_reverted_violates_spec` / `WITNESS_H9_UNBOUNDED_USER_GROUP_FILE_DOS` |
| **`H10`** | `CVE-2026-53488` (`GHSA-xhf5-7wjv-pqxp`, **CRITICAL**, `v2.3.2`) | `pkg/labels/validate.go` (`IsReserved`) | `h10_not_reserved_sound` & `h10_filterUntrustedImageLabels_sound` (`ByteSec.isPrefixOf`) | `h10_reverted_violates_spec` + `h10_reverted_violates_cri_clause` / `WITNESS_H10_RESERVED_LABEL_SMUGGLING` |
| **`M1`** | Mutant: Identifier Path-Traversal Guard | `pkg/identifiers/validate.go` (`Validate`, `maxLength=76`) | `m1_identValidate_sound` (`IdentifierSafe`) & `m1_identValidate_rejects_slash_in_bytes` [6] | `m1_mutated_violates_spec` / `WITNESS_M1_IDENTIFIER_PATH_TRAVERSAL` |
| **`M2`** | Mutant: Label `4096 B` Cap & Snapshot UID/GID Strip | `pkg/labels/validate.go`, `core/unpack/unpacker.go` | `m2_labelAndSnapshot_sound` (`filterSnapshotLabels` structural induction) | `m2_mutated_violates_spec` + `m2_mutated_violates_snapmap_clause` / `WITNESS_M2_LABEL_SIZE_AND_SNAPMAP_BYPASS` |
| **`M3`** | Mutant: Metadata GC Lease TTL Liveness | `core/metadata/gc.go` (`scanRoots`, `labelGCExpire`) | `m3_gcLeaseKeep_sound` & `m3_gcLeaseKeep_rejects_expired` (`Consensus.leaseActive`) | `m3_mutated_violates_spec` / `WITNESS_M3_EXPIRED_LEASE_GC_RETENTION` |

---

## 3. Per-Module Theorem & Axiom Audit (`lean/VerifyAxioms.lean`)

Every public project-owned theorem is checked by `#guard_msgs (whitespace := lax) in #print axioms` under `-DwarningAsError=true -Dwarn.sorry=true` (zero `Classical.choice`, zero `Quot.sound`, zero `sorryAx`):

| Module | Public Theorems | Zero-Axiom (`[]`) | `[propext]` Only | Private Lemmas |
| :--- | :---: | :---: | :---: | :---: |
| `ContainerdCodeCert.Proofs.ImageRegistryProofs` | `23` | `20` | `3` | `2` |
| `ContainerdCodeCert.Proofs.UnpackArchiveProofs` | `12` | `12` | `0` | `1` |
| `ContainerdCodeCert.Proofs.OciIsolationProofs` | `26` | `21` | `5` | `8` |
| `ContainerdCodeCert.Proofs.CompositionProofs` | `1` | `0` | `1` | `0` |
| `ContainerdCodeCert.BugInjection.Historical.H1–H10` | `40` | `40` | `0` | `0` |
| `ContainerdCodeCert.BugInjection.Mutants.M1–M3` | `11` | `11` | `0` | `0` |
| **Project-Owned Subtotal** | **`113`** | **`104`** | **`9`** | **`11`** |
| `Vendor.ConstellationCoreSingle` (`v1.4.0`) | `193` | `93` | `100` | `35` |
| **Repository Total (`agy-verify lean_pos_theorems`)** | **`306` public (`352` total)** | **`197`** | **`109`** | **`46`** |

---

## 4. Dual-Layer Live Pure-Go Parity & Anti-Mirage CVE Reintroduction

- **Layer-1A Exported Parity (`138/138`, `harness/golden_vectors_parity_test.go`):** Drives real exported `containerd v2.4.4` APIs (`images.Walk`, `images.SetChildrenLabels`, `content.Copy`, `unpack.NewUnpacker` + `Unpacker.Unpack`, `archive.Apply` with deterministic `archive.WithFilter` canary and `.`/`""`/`..` whiteout validation, `oci.WithUser` on temp rootfs, `oci.GIDFromFS` over zero-RAM synthetic `fs.FS`, `labels.IsReserved`, `identifiers.Validate`, and `labels.Validate`) under `CGO_ENABLED=0`, `GOPROXY=off`, `GOWORK=off`.
- **Layer-1B In-Package White-Box Parity (`38/38`, `harness/whitebox/*_test.go`):** Injects `//go:build containerd_whitebox` tests strictly inside disposable `TemporaryDirectory()` copies of `third_party/containerd/` to exercise unexported `dockerFetcher.Fetch` + `matchingRegistryHost` + `equalASCIIFold` over loopback `httptest.NewServer` (`H4`, `12` vectors), `archive.onUntarJSON` over streaming synthetic JSON (`H5`, `10` vectors), `unpack.layerSnapshotLabels` (`M2`, `4` vectors), and `metadata.gcContext.scanRoots` over real temporary `bbolt` lease buckets (`M3`, `12` vectors, including revoked leases deleted from BoltDB prior to scanning).
- **Anti-Mirage Enforcement:** `scripts/run_go_witness.py` intercepts `[build failed]` / `[setup failed]` and scrubs `WITNESS_*` tokens (`COMPILE_ERROR_NOT_WITNESS`), catching an initial unused `log` import in `H2` before closing `13/13 PASS_BUG_CAUGHT` across both `scripts/run_cve_reintro.py` and `rc trust-audit cve-reintro` (`live_repo_unchanged: true`, `0` silent-pass mirages, `0` compile-error mirages). Combined parity is **`176/176`** (`agreement_rate = 1.0`, **`Pearson r = 1.0`**, integer threshold `20 * 176 >= 17 * 176`, `n = 176 >= 5`).

---

## 5. Defensive Offline Audit, Exports & Holdout Isolation

Running `scripts/audit_live_containerd.py` against pinned `containerd v2.4.4` confirmed `14/14` defensive invariant guards intact (`status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched = false`, `unpatched_live_defects = 0`, `0` crash/DoS payloads). Accordingly, `scripts/export_artifacts.py` emitted:

- **`artifacts/hf_bug_injection_export.json`:** `13` schema-homogeneous benchmark rows (`10` `historical_cve` + `3` `mutant`, `language = "go"`, `domain = "go_oci_container_runtime"`, 3-way `patch_sha256` verified).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor `1.3` seeds (`S1–S4`, `core_overlap_count = 0`, 0 overlapping target files, 100% live-verified symbols at `v2.4.4` HEAD).

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, Springer, pp. 625–635, 2021. DOI: 10.1007/978-3-030-79876-5_37.

[2] R. Fielding, M. Nottingham, and J. Reschke, "HTTP Semantics," IETF RFC 9110, June 2022. DOI: 10.17487/RFC9110.

[3] A. Barth, "HTTP State Management Mechanism," IETF RFC 6265, April 2011. DOI: 10.17487/RFC6265.

[4] B. Burns, B. Grant, D. Oppenheimer, E. Brewer, and J. Wilkes, "Borg, Omega, and Kubernetes," *Communications of the ACM*, vol. 59, no. 5, pp. 50–57, May 2016. DOI: 10.1145/2890784.

[5] X. Lin, L. Lei, Y. Wang, J. Jing, K. Sun, and Q. Zhou, "A Measurement Study on Linux Container Security: Attacks and Countermeasures," in *Proceedings of the 34th Annual Computer Security Applications Conference (ACSAC '18)*, San Juan, PR, USA, pp. 418–429, December 2018. DOI: 10.1145/3274694.3274720.

[6] P. Mockapetris, "Domain Names - Implementation and Specification," IETF RFC 1035, November 1987. DOI: 10.17487/RFC1035.
