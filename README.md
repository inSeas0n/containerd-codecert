# ContainerdCodeCert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img alt="ContainerdCodeCert v1.0.0 Verification Hero" src="assets/hero-light.svg" width="900">
</picture>

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0_Pure--Init-7C3AED)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5_Kernels-1A73E8)](comparator.json)
[![ConstellationCore v1.4.0](https://img.shields.io/badge/ConstellationCore-v1.4.0_5--Pillar-0F9D58)](artifacts/constellation_core_pin.json)
[![Go Parity](https://img.shields.io/badge/Go_Parity-176%2F176_(r%3D1.0)-137333)](artifacts/go_parity_report.json)
[![CVE Reintro](https://img.shields.io/badge/CVE--Reintro-13%2F13_Caught-D93025)](artifacts/rc_cve_reintro_receipt.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-374151)](LICENSE)

**Zenodo DOI:** [`10.5281/zenodo.25631987`](https://doi.org/10.5281/zenodo.25631987) (Concept [`25631986`](https://doi.org/10.5281/zenodo.25631986)).

Machine-checked Pure-`Init` Lean `4.37.0` real-code formal verification of **`containerd/containerd v2.4.4`** (`575b6ec1f834632945ce544c157809932e75af95`, CNCF Graduated OCI container runtime powering Kubernetes) across **`10` historical CVEs (`H1–H10`, `2023–2026`, including Dec 22 2026 fixes)** and **`3` core isolation/metadata mutants (`M1–M3`)**, consuming vendored **`ConstellationCore v1.4.0`** (`ByteSec`, `MemLayout`, `Protocol`, `Consensus`, `CertComb`), paired with **`176/176`** live Pure-Go (`CGO_ENABLED=0`) parity vectors (`Pearson r = 1.0`), **`13/13`** isolated `TemporaryDirectory()` CVE-reintroduction catches, and **`5/5`** Palomar multi-kernel replay (`KERNEL_PARANOID`).

## Verified OCI Runtime & Security Surface (`H1–H10`, `M1–M3`)

| ID | Advisory / Type | Pillar (`ConstellationCore v1.4.0`) | `containerd v2.4.4` Runtime Anchor | Lean Disproof | TempDir Go Reintro |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `H1` | `CVE-2026-53493` (`GHSA-pg57-6jwg-q645`) | `Protocol` (`TransSys`, `Reachable`) | `core/images/handlers.go` (`Walk`, `MaxReferences=10000`) | `h1_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H2` | `CVE-2026-95839` (`GHSA-vwhp-8p66-mq4f`) | `ByteSec` (`sliceInBounds`) + `CertComb` | `core/images/handlers.go` (`SetChildrenMappedLabels`) | `h2_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H3` | `CVE-2026-154489` (`GHSA-hc94-p972-ch66`) | `ByteSec` (`sliceInBounds`) + `CertComb` | `core/content/helpers.go` (`Copy`, `LimitReader`) | `h3_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H4` | `CVE-2026-53490` (`GHSA-f8w3-6xjc-xvf6`) | `CertComb` (`checkAllZip`) | `core/remotes/docker/fetcher.go` (`equalASCIIFold`, header strip) | `h4_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H5` | `CVE-2023-25153` (`GHSA-259w-8hf6-59c2`) | `MemLayout` (`mulFitsBound`) | `core/images/archive/importer.go` (`onUntarJSON`, `20 MiB`) | `h5_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H6` | `CVE-2026-156994` (`GHSA-pg7v-24wh-2qrv`) | `Protocol` (`TransSys`) + `CertComb` | `core/unpack/unpacker.go` (`admit`, `unpackedLayers`) | `h6_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H7` | `CVE-2026-95838` (`GHSA-rp3h-jf77-q9p4`) | `Protocol` (`TransSys`) + `ByteSec` + `CertComb` | `pkg/archive/tar.go` (`opaqueDirs`, `validateWhiteout`) | `h7_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H8` | `CVE-2024-40635` & `CVE-2026-46680` | Pure-`Init` `OciIsolationSpec` | `pkg/oci/spec_opts.go` (`WithUser`, `MaxInt32`, `ErrRange`) | `h8_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H9` | `CVE-2026-47262` (`GHSA-jpcc-p29g-p8mq`) | `MemLayout` (`mulFitsBound`) + `CertComb` | `pkg/oci/spec_opts.go` (`wrapUserFile`, `10 MiB`) | `h9_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `H10` | `CVE-2026-53488` (`GHSA-xhf5-7wjv-pqxp`, **CRITICAL**) | `ByteSec` (`isPrefixOf`) + `CertComb` | `pkg/labels/validate.go` (`IsReserved`) | `h10_reverted_violates_spec` | `PASS_BUG_CAUGHT` |
| `M1` | Mutant: Identifier Path-Traversal Guard | `CertComb` (`checkAll`, `checkAll_sound`) | `pkg/identifiers/validate.go` (`Validate`, `maxLength=76`) | `m1_mutated_violates_spec` | `PASS_BUG_CAUGHT` |
| `M2` | Mutant: Label `4096 B` & Snapshot UID/GID Strip | Pure-`Init` structural induction | `pkg/labels/validate.go`, `core/unpack/unpacker.go` | `m2_mutated_violates_spec` | `PASS_BUG_CAUGHT` |
| `M3` | Mutant: Metadata GC Lease TTL Liveness | `Consensus` (`LeaseState`, `leaseActive`) | `core/metadata/gc.go` (`scanRoots`, `labelGCExpire`) | `m3_mutated_violates_spec` | `PASS_BUG_CAUGHT` |

Four strictly disjoint Harbor `1.3` holdout seeds (`S1–S4`: `CVE-2022-24769` `pkg/oci/spec.go`, `CVE-2020-15157` `core/remotes/docker/pusher.go`, `httpReadSeeker` `core/remotes/docker/httpreadseeker.go`, and `GenerateTokenOptions` `core/remotes/docker/auth/fetch.go`) are isolated in [codecert_bench_seeds.json](artifacts/codecert_bench_seeds.json) (`0` file and advisory overlap). Offline defensive audit of pinned `v2.4.4` reports **`CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`14/14` probes, `0` unpatched defects, `0` Go `"unsafe"`/`"C"` imports).

## Anti-Goodhart Dual-TCB & Proof Footprint

The `<= 5.0%` Tier-1 human-audit budget is strictly enforced over the **4-strata project-owned denominator (`5,299` LOC)**, excluding vendored `ConstellationCoreSingle.lean` (`v1.4.0`, `3,353` stripped / `4,077` raw LOC):

| Stratum | Scope | Stripped LOC | Owned % | Repo % |
| :--- | :--- | :---: | :---: | :---: |
| **1. Tier-1 Security Spec** | `Spec/SecuritySpec.lean` (human-audited) | `38` | **`0.7171%`** | `0.4392%` |
| **2. Tier-2 Models** | `Spec/{ImageRegistry,UnpackArchive,OciIsolation}Spec.lean` | `320` | `6.0389%` | `3.6986%` |
| **3. Disjoint Lean Proofs** | `Proofs/`, `BugInjection/`, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors`, `ContainerdCodeCert` | `1,688` | `31.8551%` | `19.5099%` |
| **4. Safe Host Harness** | Pure-Go `harness/` (`1,394` LOC, `0 unsafe`) + Python (`1,859` LOC) | `3,253` | `61.3889%` | `37.5982%` |
| **Project-Owned Total** | **4-Strata Tier-1 Denominator (Vendor Excluded)** | **`5,299`** | **`100.00%`** | `61.2460%` |
| **5. Vendored Canon** | `Vendor/ConstellationCoreSingle.lean` (`v1.4.0`, verbatim) | `3,353` | *(excluded)* | `38.7540%` |
| **Full-Repo Total** | **5-Strata Sum (`rc` bridge: `7,237 + 21 + 1,394 = 8,652`)** | **`8,652`** | — | **`100.00%`** |

All **`113/113`** public project-owned theorems (`104` zero-axiom `[]` + `9` `[propext]`, `124` owned total with `11` private helpers, `352` repo-wide declarations with vendored `ConstellationCore v1.4.0`) depend on `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, and `0 native_decide`. See [TRUSTED_BASE.md](docs/TRUSTED_BASE.md) and [REPORT.md](docs/REPORT.md) for complete proofs, exact `rc` reconciliation, and modeling boundaries.

## Quickstart Reproduction

```bash
# Run from the repository root (containerd-codecert/)
sha256sum -c SHA256SUMS.txt

# 1. Build Pure-Init Lean 4.37.0 proof tower, check 176 golden vectors & 10/10 neg controls
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd lean && for f in neg/neg_*.lean; do ! lake env lean -D warningAsError=true -D warn.sorry=true "$f"; done)

# 2. Shallow-clone read-only containerd v2.4.4 pin (gitignored) and warm Go module cache
git clone --depth 1 --branch v2.4.4 https://github.com/containerd/containerd.git third_party/containerd
(cd third_party/containerd && GOWORK=off go mod download)

# 3. Run Layer-1A exported Pure-Go parity & witnesses, then Layer-1B + 13/13 isolated TempDir CVE-reintro
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -v -count=1 .)
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty

# 4. Run Dual-TCB self-test (10/10), boundary audit, offline live audit, pytest, and ruff
python3 -m scripts.trust_audit self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 -m scripts.audit_live_containerd . --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
```

<!-- fleet:constellation:start -->
Part of the [Jordan D. Endres](https://jordanendres.com) Formal Verification Constellation (`ConstellationCore v1.4.0` · Palomar 5-kernel certified · CNCF Pure-Go suite alongside `coredns-codecert`, `traefik-codecert`, `argocd-codecert`, `nats-codecert`, and `caddy-codecert`).
<!-- fleet:constellation:end -->

## Attribution & Non-Affiliation

Authored by **Jordan D. Endres** (`Independent Researcher`, Madison, WI; `jdendres93@gmail.com`; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [`https://jordanendres.com`](https://jordanendres.com)) with AI assistance from Gemini 4 Neon xHigh. Independent personal research; not affiliated with, endorsed by, or sponsored by Google LLC, Google DeepMind, Alphabet Inc., Springer Nature / Nature Portfolio, the Cloud Native Computing Foundation (CNCF), or the containerd Project. Released under the [MIT License](LICENSE).
