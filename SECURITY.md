# Security Policy

## Scope & Defensive-Only Verification Posture

`ContainerdCodeCert` is a defensive-only formal verification and regression-audit repository targeting historical, already-patched vulnerabilities and core isolation/metadata invariants in `containerd/containerd` (`v2.4.4`, commit `575b6ec1f834632945ce544c157809932e75af95`).

- **Zero unpatched live defects disclosed:** All 10 historical CVEs (`H1`–`H10`) studied in this campaign were fixed upstream in or prior to `containerd v2.4.4`, and all 3 invariant mutants (`M1`–`M3`) verify existing `v2.4.4` safety guards (`artifacts/live_audit_report.json`: `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched = false`, `unpatched_live_defects = 0`).
- **Zero exploit or DoS payloads:** All formal witnesses and Go regression tests are benign static-verifier / local in-process unit checks running strictly against isolated ephemeral `TemporaryDirectory()` sandboxes (`0` network attacks, `0` crash/DoS payloads).

## Reporting a Security Vulnerability

### Upstream `containerd/containerd` Vulnerabilities

If you discover a **new, unpatched vulnerability in `containerd/containerd`**, please report it privately to the **containerd Security Advisors** following the official upstream Security Disclosure Process:

- **Upstream Security Policy:** https://github.com/containerd/project/blob/main/SECURITY.md#reporting-a-vulnerability
- **GitHub Security Advisories:** https://github.com/containerd/containerd/security/advisories
- **Containerd Security Portal:** https://containerd.io/security/

Do **not** open a public GitHub issue or public pull request for an undisclosed upstream `containerd` vulnerability.

### Issues in `ContainerdCodeCert` Verification Artifacts

For soundness bugs, TCB scanner gaps, or reproducibility defects in `ContainerdCodeCert` itself, contact **Jordan D. Endres** (`jdendres93@gmail.com`).
