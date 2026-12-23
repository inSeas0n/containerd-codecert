# M2 — MUTANT-M2-LABEL-BUDGET-AND-SNAPMAP

- **Category:** `mutant`
- **Target File(s):** `pkg/labels/validate.go`, `core/unpack/unpacker.go`
- **Patch:** `patches/M2_mutant_label_size_and_snapmap.diff`
- **Witness Token:** `WITNESS_M2_LABEL_SIZE_AND_SNAPMAP_BYPASS`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Mutants.M2.m2_mutated_violates_spec`

## Summary

Mutant disabling 4096-byte label size limit in pkg/labels/validate.go and UID/GID mapping strip in core/unpack/unpacker.go.
