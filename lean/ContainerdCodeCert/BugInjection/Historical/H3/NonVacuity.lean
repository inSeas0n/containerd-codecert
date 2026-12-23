import ContainerdCodeCert.BugInjection.Historical.H3.Witness
import ContainerdCodeCert.Proofs.ImageRegistryProofs

namespace ContainerdCodeCert.BugInjection.Historical.H3

open ContainerdCodeCert.Spec

theorem h3_clean_rejects_witness :
    cdContentCopyAdmit (.exact witnessExpected) witnessOffset witnessExcessBytes = false := rfl

theorem h3_clean_admits_positive :
    cdContentCopyAdmit (.exact witnessExpected) witnessOffset positiveBytes = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H3
