import ContainerdCodeCert.BugInjection.Historical.H7.Witness
import ContainerdCodeCert.BugInjection.Historical.H7.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H7

open ContainerdCodeCert.Spec

theorem h7_reverted_violates_spec :
    opaqueWalksReverted witnessRepeatCount = 2 ∧
    ¬ OpaqueWhiteoutOnce (opaqueWalksReverted witnessRepeatCount) := by
  refine ⟨rfl, ?_⟩
  intro hle
  have hlt : 1 < opaqueWalksReverted witnessRepeatCount := by decide
  exact Nat.lt_irrefl 1 (Nat.lt_of_lt_of_le hlt hle)

end ContainerdCodeCert.BugInjection.Historical.H7
