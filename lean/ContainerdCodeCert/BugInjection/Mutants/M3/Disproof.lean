import ContainerdCodeCert.BugInjection.Mutants.M3.Witness
import ContainerdCodeCert.BugInjection.Mutants.M3.NonVacuity

namespace ContainerdCodeCert.BugInjection.Mutants.M3

open ContainerdCodeCert.Spec

theorem m3_mutated_violates_spec :
    gcLeaseKeepMutated witnessLease witnessExpiredNow = true ∧
    ¬ GcLeaseRetainedSafe witnessLease witnessExpiredNow := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  exact Nat.lt_irrefl 160 hsafe.2

end ContainerdCodeCert.BugInjection.Mutants.M3
