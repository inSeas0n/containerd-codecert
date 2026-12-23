import ContainerdCodeCert.BugInjection.Mutants.M2.Witness
import ContainerdCodeCert.BugInjection.Mutants.M2.NonVacuity

namespace ContainerdCodeCert.BugInjection.Mutants.M2

open ContainerdCodeCert.Spec

theorem m2_mutated_violates_spec :
    labelValidateMutated witnessKeyLen witnessValLen = true ∧
    ¬ LabelAndSnapshotSafe witnessKeyLen witnessValLen false false := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  have hlt : CD_MAX_LABEL_BYTES < witnessKeyLen + witnessValLen := by decide
  exact Nat.lt_irrefl CD_MAX_LABEL_BYTES (Nat.lt_of_lt_of_le hlt hsafe.1)

theorem m2_mutated_violates_snapmap_clause :
    let out := filterSnapshotLabelsMutated witnessSnapLabels
    cdHasSnapLabel .uidMapping out = true ∧
    ¬ LabelAndSnapshotSafe 32 64 (cdHasSnapLabel .uidMapping out) (cdHasSnapLabel .gidMapping out) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.2.1

end ContainerdCodeCert.BugInjection.Mutants.M2
