import ContainerdCodeCert.BugInjection.Historical.H6.Witness
import ContainerdCodeCert.Proofs.UnpackArchiveProofs

namespace ContainerdCodeCert.BugInjection.Historical.H6

open ContainerdCodeCert.Spec

theorem h6_clean_rejects_amplified_manifest :
    cdUnpackManifestAdmit 0 200 101 100 = false := rfl

theorem h6_clean_admits_positive :
    cdUnpackManifestAdmit 0 positiveChildren positiveConfigs positiveLayers = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H6
