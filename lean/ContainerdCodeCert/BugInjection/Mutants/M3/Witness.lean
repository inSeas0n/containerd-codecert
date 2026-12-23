import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Mutants.M3

open ContainerdCodeCert.Spec
open ConstellationCore

/-- Mutated `core/metadata/gc.go`: retains leases after `grantTick + ttl <= now`. -/
def gcLeaseKeepMutated (st : Consensus.LeaseState) (_now : Nat) : Bool := !st.revoked

def witnessLease : Consensus.LeaseState := { grantTick := 100, ttl := 60, revoked := false }
def witnessExpiredNow : Nat := 160
def positiveActiveNow : Nat := 159

end ContainerdCodeCert.BugInjection.Mutants.M3
