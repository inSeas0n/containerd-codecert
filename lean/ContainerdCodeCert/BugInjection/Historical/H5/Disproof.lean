import ContainerdCodeCert.BugInjection.Historical.H5.Witness
import ContainerdCodeCert.BugInjection.Historical.H5.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H5

open ContainerdCodeCert.Spec

theorem h5_reverted_violates_spec :
    archiveJsonAdmitReverted witnessOversizedJson = true ∧
    ¬ ArchiveJsonBounded witnessOversizedJson := by
  refine ⟨rfl, ?_⟩
  intro hle
  have hlt : CD_ARCHIVE_JSON_LIMIT < witnessOversizedJson := by decide
  exact Nat.lt_irrefl CD_ARCHIVE_JSON_LIMIT (Nat.lt_of_lt_of_le hlt hle)

end ContainerdCodeCert.BugInjection.Historical.H5
