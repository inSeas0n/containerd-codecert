import ContainerdCodeCert.BugInjection.Historical.H8.Witness
import ContainerdCodeCert.BugInjection.Historical.H8.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H8

open ContainerdCodeCert.Spec

theorem h8_reverted_violates_spec :
    withUserAdmitReverted (.validNonNeg witnessWrapUid) = true ∧
    ¬ UidGidNoOverflow true false witnessWrapUid := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.2 with
  | inl hfalse => cases hfalse
  | inr hle =>
    have hlt : CD_MAX_USER_ID < witnessWrapUid := by decide
    exact Nat.lt_irrefl CD_MAX_USER_ID (Nat.lt_of_lt_of_le hlt hle)

theorem h8_reverted_violates_errRange_clause :
    withUserAdmitReverted .errRange = true ∧
    ¬ UidGidNoOverflow true true 0 := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.1

end ContainerdCodeCert.BugInjection.Historical.H8
