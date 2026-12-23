import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.BugInjection.Historical.H3

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `content.Copy`: accepts oversized streams with `streamAvail > expected - offset`. -/
def contentCopyAdmitReverted (sz : CdContentSize) (offset streamAvail : Nat) : Bool :=
  match sz with
  | .invalidNeg => false
  | .unknown => true
  | .exact expected =>
      ConstellationCore.ByteSec.sliceInBounds offset 0 expected &&
      Nat.ble (expected - offset) streamAvail

def witnessExpected : Nat := 64
def witnessOffset : Nat := 0
def witnessExcessBytes : Nat := 1088
def positiveBytes : Nat := 64

end ContainerdCodeCert.BugInjection.Historical.H3
