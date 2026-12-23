import ContainerdCodeCert.BugInjection.Mutants.M1.Witness
import ContainerdCodeCert.BugInjection.Mutants.M1.NonVacuity

namespace ContainerdCodeCert.BugInjection.Mutants.M1

open ContainerdCodeCert.Spec

theorem m1_mutated_violates_spec :
    identValidateMutated witnessTraversal = true ∧
    ¬ IdentifierSafe witnessTraversal.length
      (ConstellationCore.CertComb.checkAll cdIsIdentAllowed witnessTraversal)
      (cdNoEdgeSep witnessTraversal)
      (cdNoDoubleSep false witnessTraversal) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.2.2.1

end ContainerdCodeCert.BugInjection.Mutants.M1
