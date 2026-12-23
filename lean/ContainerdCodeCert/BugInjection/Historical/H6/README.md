# H6 — CVE-2026-156994 (GHSA-pg7v-24wh-2qrv)

- **Category:** `historical_cve`
- **Target File(s):** `core/unpack/unpacker.go`
- **Patch:** `patches/H6_cve_2026_156994_unpack_repetitive_manifests.diff`
- **Witness Token:** `WITNESS_H6_UNPACK_REPETITIVE_MANIFEST_DOS`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec`

## Summary

Unpacker omits reference cap and shared-config deduplication when unpacking repetitive manifests.
