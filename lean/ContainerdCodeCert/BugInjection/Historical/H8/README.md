# H8 — CVE-2024-40635 (GHSA-265r-hfxg-fhmg)

- **Category:** `historical_cve`
- **Target File(s):** `pkg/oci/spec_opts.go`
- **Patch:** `patches/H8_cve_2024_40635_cve_2026_46680_uid_overflow.diff`
- **Witness Token:** `WITNESS_H8_UID_OVERFLOW_RUNASNONROOT_EVASION`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H8.h8_reverted_violates_spec`

## Summary

WithUser omits MaxInt32 and ErrRange rejection, wrapping 2^32 to UID 0 and falling back to /etc/passwd on numeric overflow (CVE-2024-40635 & CVE-2026-46680).
