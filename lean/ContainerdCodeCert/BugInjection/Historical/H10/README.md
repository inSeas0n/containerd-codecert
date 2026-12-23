# H10 — CVE-2026-53488 (GHSA-xhf5-7wjv-pqxp)

- **Category:** `historical_cve`
- **Target File(s):** `pkg/labels/validate.go`
- **Patch:** `patches/H10_cve_2026_53488_reserved_label_smuggling.diff`
- **Witness Token:** `WITNESS_H10_RESERVED_LABEL_SMUGGLING`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H10.h10_reverted_violates_spec`

## Summary

labels.IsReserved fails to reject containerd.io/ and io.cri-containerd reserved prefixes from untrusted image config labels.
