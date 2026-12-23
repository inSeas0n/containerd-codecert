import ContainerdCodeCert.BugInjection.Historical.H2.Witness
import ContainerdCodeCert.Proofs.ImageRegistryProofs

namespace ContainerdCodeCert.BugInjection.Historical.H2

open ContainerdCodeCert.Spec

theorem h2_clean_rejects_witness :
    cdReferrerLabelAdmit witnessValid witnessShortLen = false := rfl

theorem h2_clean_rejects_short_valid :
    cdReferrerLabelAdmit true witnessShortLen = false := rfl

theorem h2_clean_admits_positive :
    cdReferrerLabelAdmit true positiveLen = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H2
