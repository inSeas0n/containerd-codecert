import ContainerdCodeCert.Spec.UnpackArchiveSpec

namespace ContainerdCodeCert.BugInjection.Historical.H7

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `applyNaive`: every `.wh..wh..opq` entry increments directory walks unconditionally. -/
def opaqueWalksReverted (opaqueMarkerCount : Nat) : Nat := opaqueMarkerCount

def opaqueWalksFixed (opaqueMarkerCount : Nat) : Nat :=
  match opaqueMarkerCount with
  | 0 => 0
  | _ + 1 => 1

def witnessRepeatCount : Nat := 2

end ContainerdCodeCert.BugInjection.Historical.H7
