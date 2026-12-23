# M1 — MUTANT-M1-IDENTIFIER-TRAVERSAL

- **Category:** `mutant`
- **Target File(s):** `pkg/identifiers/validate.go`
- **Patch:** `patches/M1_mutant_identifier_path_traversal.diff`
- **Witness Token:** `WITNESS_M1_IDENTIFIER_PATH_TRAVERSAL`
- **Lean Disproof:** `ContainerdCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec`

## Summary

Mutant omitting regex and maxLength=76 checks in pkg/identifiers/validate.go allows path-traversal components ('../escape').
