# H2 — CVE-2026-95839 (GHSA-vwhp-8p66-mq4f)

- **Category:** `historical_cve`
- **Target File(s):** `core/images/handlers.go`
- **Patch:** `patches/H2_cve_2026_95839_malformed_digest_panic.diff`
- **Witness Token:** `WITNESS_H2_MALFORMED_DIGEST_SLICE_PANIC`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec`

## Summary

Unrecovered slice-bounds panic in SetChildrenMappedLabels on malformed or short io.containerd.manifest.subject digest.
