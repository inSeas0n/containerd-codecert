import ContainerdCodeCert.BugInjection.Historical.H6.Witness
import ContainerdCodeCert.BugInjection.Historical.H6.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H6

open ContainerdCodeCert.Spec
open ConstellationCore

theorem h6_reverted_violates_spec :
    ∃ s, Protocol.Reachable cdUnpackSysReverted s ∧
      ¬ UnpackBoundedUnique s.refs s.unpacksForConfig := by
  have h0 : Protocol.Reachable cdUnpackSysReverted initUnpackState :=
    Protocol.Reachable.init (And.intro rfl (And.intro rfl rfl))
  have h1 := Protocol.Reachable.step h0
    (CdUnpackStepReverted.queueManifestUnbounded initUnpackState 201 101 100)
  refine ⟨_, h1, ?_⟩
  intro hsafe
  have hlt : CD_MAX_REFERENCES < 0 + 201 + cdUnpackExtraRefs 101 100 := by decide
  exact Nat.lt_irrefl CD_MAX_REFERENCES (Nat.lt_of_lt_of_le hlt hsafe.1)

theorem h6_reverted_violates_unique_unpack_clause :
    ∃ s, Protocol.Reachable cdUnpackSysReverted s ∧
      ¬ UnpackBoundedUnique s.refs s.unpacksForConfig := by
  have h0 : Protocol.Reachable cdUnpackSysReverted initUnpackState :=
    Protocol.Reachable.init (And.intro rfl (And.intro rfl rfl))
  have h1 := Protocol.Reachable.step h0
    (CdUnpackStepReverted.handleConfigUnbounded initUnpackState)
  have h2 := Protocol.Reachable.step h1
    (CdUnpackStepReverted.handleConfigUnbounded _)
  refine ⟨_, h2, ?_⟩
  intro hsafe
  have hlt : 1 < 0 + 1 + 1 := by decide
  exact Nat.lt_irrefl 1 (Nat.lt_of_lt_of_le hlt hsafe.2)

end ContainerdCodeCert.BugInjection.Historical.H6
