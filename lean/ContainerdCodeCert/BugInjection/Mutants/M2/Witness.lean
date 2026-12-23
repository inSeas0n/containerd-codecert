import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Mutants.M2

open ContainerdCodeCert.Spec

/-- Mutated `labels.Validate` and `layerSnapshotLabels`: permits >4096 bytes and retains uid/gid mapping labels. -/
def labelValidateMutated (_keyLen _valLen : Nat) : Bool := true
def filterSnapshotLabelsMutated (ks : List CdSnapLabelKind) : List CdSnapLabelKind := ks

def witnessKeyLen : Nat := 100
def witnessValLen : Nat := 4000
def witnessSnapLabels : List CdSnapLabelKind := [.uidMapping, .gidMapping, .userAnnotation]

end ContainerdCodeCert.BugInjection.Mutants.M2
