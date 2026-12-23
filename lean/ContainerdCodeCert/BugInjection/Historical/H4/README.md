# H4 — CVE-2026-53490 (GHSA-f8w3-6xjc-xvf6)

- **Category:** `historical_cve`
- **Target File(s):** `core/remotes/docker/fetcher.go`
- **Patch:** `patches/H4_cve_2026_53490_cross_origin_token_reflection.diff`
- **Witness Token:** `WITNESS_H4_CROSS_ORIGIN_TOKEN_REFLECTION`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec`

## Summary

Cross-origin external descriptor URL fetch retains Authorization/Proxy-Authorization/Cookie headers.
