# H5 — CVE-2023-25153 (GHSA-259w-8hf6-59c2)

- **Category:** `historical_cve`
- **Target File(s):** `core/images/archive/importer.go`
- **Patch:** `patches/H5_cve_2023_25153_archive_json_oom.diff`
- **Witness Token:** `WITNESS_H5_ARCHIVE_JSON_UNBOUNDED_READ`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec`

## Summary

Unbounded JSON decoding in OCI archive importer onUntarJSON without 20 MiB io.LimitReader cap.
