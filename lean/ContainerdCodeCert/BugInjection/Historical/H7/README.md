# H7 — CVE-2026-95838 (GHSA-rp3h-jf77-q9p4)

- **Category:** `historical_cve`
- **Target File(s):** `pkg/archive/tar.go`
- **Patch:** `patches/H7_cve_2026_95838_repeated_opaque_whiteout.diff`
- **Witness Token:** `WITNESS_H7_REPEATED_OPAQUE_WHITEOUT_REWALK`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec`

## Summary

applyNaive omits opaqueDirs[dir] cache, re-walking directory tree on every repeated .wh..wh..opq marker.
