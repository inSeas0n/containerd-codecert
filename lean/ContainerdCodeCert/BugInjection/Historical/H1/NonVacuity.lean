import ContainerdCodeCert.BugInjection.Historical.H1.Witness
import ContainerdCodeCert.Proofs.ImageRegistryProofs

namespace ContainerdCodeCert.BugInjection.Historical.H1

open ContainerdCodeCert.Spec

theorem h1_clean_rejects_witness :
    cdWalkAdmit witnessSeen witnessBatch = false := rfl

theorem h1_clean_admits_positive :
    cdWalkAdmit positiveSeen positiveBatch = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H1
