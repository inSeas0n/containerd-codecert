import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.BugInjection.Historical.H1

open ContainerdCodeCert.Spec
open ConstellationCore

/-- Reverted pre-fix `core/images/handlers.go` transition relation: omits `traversal.MaxReferences` check in `Walk`. -/
inductive CdWalkStepReverted : CdWalkState → CdWalkState → Prop where
  | admitBatchUnbounded (s : CdWalkState) (batch : Nat) :
      CdWalkStepReverted s { refs := s.refs + batch }

def cdWalkSysReverted : Protocol.TransSys CdWalkState where
  init s := s = { refs := 0 }
  step := CdWalkStepReverted

def witnessSeen : Nat := 10000
def witnessBatch : Nat := 1
def positiveSeen : Nat := 9999
def positiveBatch : Nat := 1

end ContainerdCodeCert.BugInjection.Historical.H1
