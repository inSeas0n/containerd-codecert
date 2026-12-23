# H1 — CVE-2026-53493 (GHSA-pg57-6jwg-q645)

- **Category:** `historical_cve`
- **Target File(s):** `core/images/handlers.go`
- **Patch:** `patches/H1_cve_2026_53493_oci_graph_amplification.diff`
- **Witness Token:** `WITNESS_H1_OCI_GRAPH_AMPLIFICATION_UNBOUNDED`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec`

## Summary

Unbounded OCI image index graph traversal allowing reference amplification past MaxReferences=10000.
