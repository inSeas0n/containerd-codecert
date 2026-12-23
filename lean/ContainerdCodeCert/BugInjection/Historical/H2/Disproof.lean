import ContainerdCodeCert.BugInjection.Historical.H2.Witness
import ContainerdCodeCert.BugInjection.Historical.H2.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H2

open ContainerdCodeCert.Spec

theorem h2_reverted_violates_spec :
    referrerLabelAdmitReverted witnessValid witnessShortLen = true ∧
    ¬ ReferrerDigestSliceSafe witnessValid witnessShortLen := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe.1

theorem h2_reverted_violates_length_clause :
    referrerLabelAdmitReverted true witnessShortLen = true ∧
    ¬ ReferrerDigestSliceSafe true witnessShortLen := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  have hlt : witnessShortLen < CD_REFERRER_DIGEST_LEN := by decide
  exact Nat.lt_irrefl witnessShortLen (Nat.lt_of_lt_of_le hlt hsafe.2)

end ContainerdCodeCert.BugInjection.Historical.H2
