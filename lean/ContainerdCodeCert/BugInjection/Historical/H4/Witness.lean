import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.BugInjection.Historical.H4

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `dockerFetcher.Fetch`: forwards caller headers unmodified to cross-origin descriptor URLs. -/
def prepareExternalHeadersReverted (_sameOrigin : Bool) (hdrs : List CdHeaderName) : List CdHeaderName :=
  hdrs

def witnessHeaders : List CdHeaderName := [.authorization, .cookie, .accept]

end ContainerdCodeCert.BugInjection.Historical.H4
