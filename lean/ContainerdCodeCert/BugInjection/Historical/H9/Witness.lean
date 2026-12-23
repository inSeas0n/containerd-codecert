import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.BugInjection.Historical.H9

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `wrapUserFile`: accepts arbitrary-sized `/etc/group` and `/etc/passwd` files without 10 MiB cap. -/
def userFileAdmitReverted (_isRegular : Bool) (_fileBytes : Nat) : Bool := true

def witnessOversizedGroupFile : Nat := CD_MAX_USER_FILE_BYTES + 64
def positiveGroupFile : Nat := 1024

end ContainerdCodeCert.BugInjection.Historical.H9
