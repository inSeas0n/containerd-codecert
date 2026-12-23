import ContainerdCodeCert.BugInjection.Historical.H1.Witness
import ContainerdCodeCert.BugInjection.Historical.H1.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H1

open ContainerdCodeCert.Spec
open ConstellationCore

theorem h1_reverted_violates_spec :
    ∃ s, Protocol.Reachable cdWalkSysReverted s ∧
      ¬ (s.refs ≤ CD_MAX_REFERENCES) := by
  refine ⟨{ refs := CD_MAX_REFERENCES + 1 }, ?_, ?_⟩
  · have h0 : Protocol.Reachable cdWalkSysReverted { refs := 0 } :=
      Protocol.Reachable.init rfl
    have h1 : Protocol.Reachable cdWalkSysReverted { refs := witnessSeen } :=
      Protocol.Reachable.step h0 (CdWalkStepReverted.admitBatchUnbounded { refs := 0 } witnessSeen)
    exact Protocol.Reachable.step h1 (CdWalkStepReverted.admitBatchUnbounded { refs := witnessSeen } witnessBatch)
  · intro hle
    exact Nat.lt_irrefl CD_MAX_REFERENCES (Nat.lt_of_lt_of_le (Nat.lt_succ_self CD_MAX_REFERENCES) hle)

end ContainerdCodeCert.BugInjection.Historical.H1
