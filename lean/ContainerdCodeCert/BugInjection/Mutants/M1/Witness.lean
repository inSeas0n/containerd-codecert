import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Mutants.M1

open ContainerdCodeCert.Spec

/-- Mutated `identifiers.Validate`: accepts any non-empty byte string without regex or 76-byte cap. -/
def identValidateMutated (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | _ :: _ => true

def witnessTraversal : List Nat := [46, 46, 47, 101, 115, 99, 97, 112, 101]
def positiveIdent : List Nat := [107, 56, 115, 46, 105, 111]

end ContainerdCodeCert.BugInjection.Mutants.M1
