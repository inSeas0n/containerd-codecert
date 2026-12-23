import ContainerdCodeCert.BugInjection.Historical.H3.Witness
import ContainerdCodeCert.BugInjection.Historical.H3.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H3

open ContainerdCodeCert.Spec

theorem h3_reverted_violates_spec :
    contentCopyAdmitReverted (.exact witnessExpected) witnessOffset witnessExcessBytes = true ∧
    ¬ ContentCopyBounded true witnessOffset witnessExpected witnessExcessBytes := by
  refine ⟨rfl, ?_⟩
  intro hbounded
  cases hbounded with
  | inl hfalse => cases hfalse
  | inr hpair =>
    exact (by decide : witnessExcessBytes ≠ witnessExpected - witnessOffset) hpair.2

end ContainerdCodeCert.BugInjection.Historical.H3
