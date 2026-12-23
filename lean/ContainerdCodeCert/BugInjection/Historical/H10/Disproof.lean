import ContainerdCodeCert.BugInjection.Historical.H10.Witness
import ContainerdCodeCert.BugInjection.Historical.H10.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H10

open ContainerdCodeCert.Spec

theorem h10_reverted_violates_spec :
    isReservedLabelReverted witnessContainerdLabel = false ∧
    ¬ NoReservedLabelSmuggled
      (ConstellationCore.ByteSec.isPrefixOf cdReservedPrefixBytes witnessContainerdLabel)
      (ConstellationCore.ByteSec.isPrefixOf cdCriPrefixBytes witnessContainerdLabel) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.1

theorem h10_reverted_violates_cri_clause :
    isReservedLabelReverted witnessCriLabel = false ∧
    ¬ NoReservedLabelSmuggled
      (ConstellationCore.ByteSec.isPrefixOf cdReservedPrefixBytes witnessCriLabel)
      (ConstellationCore.ByteSec.isPrefixOf cdCriPrefixBytes witnessCriLabel) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.2

end ContainerdCodeCert.BugInjection.Historical.H10
