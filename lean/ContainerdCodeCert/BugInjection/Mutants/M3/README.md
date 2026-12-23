# M3 — MUTANT-M3-GC-LEASE-EXPIRATION

- **Category:** `mutant`
- **Target File(s):** `core/metadata/gc.go`
- **Patch:** `patches/M3_mutant_gc_lease_expiration.diff`
- **Witness Token:** `WITNESS_M3_EXPIRED_LEASE_GC_RETENTION`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Mutants.M3.m3_mutated_violates_spec`

## Summary

Mutant ignoring expThreshold.After(exp) in gcContext.scanRoots (core/metadata/gc.go) retains expired leases indefinitely against ConstellationCore.Consensus.leaseActive.
