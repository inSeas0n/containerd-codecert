import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Historical.H8

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `WithUser`: falls back to username lookup on `ErrRange` and accepts `n > MaxInt32`. -/
def withUserAdmitReverted (p : CdParsedInt) : Bool :=
  match p with
  | .errRange => true
  | .validNeg => true
  | .validNonNeg _ => true
  | .nonNumeric => true

def witnessWrapUid : Nat := 4294967296
def positiveUid : Nat := 1000

end ContainerdCodeCert.BugInjection.Historical.H8
