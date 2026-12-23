import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.BugInjection.Historical.H5

open ContainerdCodeCert.Spec

/-- Reverted pre-fix `onUntarJSON`: decodes arbitrary-length JSON streams without `jsonLimit = 20 MiB`. -/
def archiveJsonAdmitReverted (_jsonBytes : Nat) : Bool := true

def witnessOversizedJson : Nat := CD_ARCHIVE_JSON_LIMIT + 1024
def positiveJson : Nat := 4096

end ContainerdCodeCert.BugInjection.Historical.H5
