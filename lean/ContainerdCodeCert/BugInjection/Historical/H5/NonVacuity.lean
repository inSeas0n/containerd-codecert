import ContainerdCodeCert.BugInjection.Historical.H5.Witness
import ContainerdCodeCert.Proofs.ImageRegistryProofs

namespace ContainerdCodeCert.BugInjection.Historical.H5

open ContainerdCodeCert.Spec

theorem h5_clean_rejects_witness :
    cdArchiveJsonAdmit witnessOversizedJson = false := rfl

theorem h5_clean_admits_positive :
    cdArchiveJsonAdmit positiveJson = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H5
