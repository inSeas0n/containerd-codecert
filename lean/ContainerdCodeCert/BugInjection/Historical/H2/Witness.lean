import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.BugInjection.Historical.H2

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `SetChildrenMappedLabels`: slices `encoded[:12]` without validating digest or length. -/
def referrerLabelAdmitReverted (_validDigest : Bool) (_encodedLen : Nat) : Bool := true

def witnessValid : Bool := false
def witnessShortLen : Nat := 3
def positiveLen : Nat := 64

end ContainerdCodeCert.BugInjection.Historical.H2
