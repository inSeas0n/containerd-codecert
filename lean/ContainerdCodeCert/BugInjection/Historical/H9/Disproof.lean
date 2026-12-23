import ContainerdCodeCert.BugInjection.Historical.H9.Witness
import ContainerdCodeCert.BugInjection.Historical.H9.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H9

open ContainerdCodeCert.Spec

theorem h9_reverted_violates_spec :
    userFileAdmitReverted true witnessOversizedGroupFile = true ∧
    ¬ UserFileReadSafe true witnessOversizedGroupFile := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  have hlt : CD_MAX_USER_FILE_BYTES < witnessOversizedGroupFile := by decide
  exact Nat.lt_irrefl CD_MAX_USER_FILE_BYTES (Nat.lt_of_lt_of_le hlt hsafe.2)

end ContainerdCodeCert.BugInjection.Historical.H9
