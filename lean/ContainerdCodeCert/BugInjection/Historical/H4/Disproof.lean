import ContainerdCodeCert.BugInjection.Historical.H4.Witness
import ContainerdCodeCert.BugInjection.Historical.H4.NonVacuity

namespace ContainerdCodeCert.BugInjection.Historical.H4

open ContainerdCodeCert.Spec

theorem h4_reverted_violates_spec :
    let out := prepareExternalHeadersReverted false witnessHeaders
    cdHasHeader .authorization out = true ∧
    ¬ ExternalUrlCredsSafe false
      (cdHasHeader .authorization out)
      (cdHasHeader .proxyAuthorization out)
      (cdHasHeader .cookie out)
      (cdHasHeader .cookie2 out) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe with
  | inl hsame => cases hsame
  | inr hclean => cases hclean.1

theorem h4_reverted_violates_cookie_clause :
    let out := prepareExternalHeadersReverted false [.cookie, .accept]
    cdHasHeader .cookie out = true ∧
    ¬ ExternalUrlCredsSafe false
      (cdHasHeader .authorization out)
      (cdHasHeader .proxyAuthorization out)
      (cdHasHeader .cookie out)
      (cdHasHeader .cookie2 out) := by
  refine ⟨rfl, ?_⟩
  intro hsafe
  cases hsafe with
  | inl hsame => cases hsame
  | inr hclean => cases hclean.2.2.1

end ContainerdCodeCert.BugInjection.Historical.H4
