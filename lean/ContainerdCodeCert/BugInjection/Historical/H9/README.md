# H9 — CVE-2026-47262 (GHSA-jpcc-p29g-p8mq)

- **Category:** `historical_cve`
- **Target File(s):** `pkg/oci/spec_opts.go`
- **Patch:** `patches/H9_cve_2026_47262_unbounded_group_parsing.diff`
- **Witness Token:** `WITNESS_H9_UNBOUNDED_USER_GROUP_FILE_DOS`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H9.h9_reverted_violates_spec`

## Summary

wrapUserFile omits 10 MiB maxUserFileBytes LimitedReader cap, allowing image /etc/group OOM DoS.
