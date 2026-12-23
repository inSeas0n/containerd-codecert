# H3 — CVE-2026-154489 (GHSA-hc94-p972-ch66)

- **Category:** `historical_cve`
- **Target File(s):** `core/content/helpers.go`
- **Patch:** `patches/H3_cve_2026_154489_unbounded_layer_stream.diff`
- **Witness Token:** `WITNESS_H3_UNBOUNDED_LAYER_STREAM_COMMIT`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec`

## Summary

Unbounded layer stream copy into content store omitting io.LimitReader and excess-byte rejection.
