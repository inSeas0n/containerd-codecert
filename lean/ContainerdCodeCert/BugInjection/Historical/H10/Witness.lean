import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Historical.H10

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `labels.IsReserved`: treats reserved prefixes as ordinary user labels. -/
def isReservedLabelReverted (_key : List Nat) : Bool := false

def witnessContainerdLabel : List Nat := cdReservedPrefixBytes ++ [114, 117, 110]
def witnessCriLabel : List Nat := cdCriPrefixBytes ++ [46, 104, 111, 111, 107]
def positiveUserLabel : List Nat := [97, 112, 112, 46, 118, 101, 114]

end ContainerdCodeCert.BugInjection.Historical.H10
