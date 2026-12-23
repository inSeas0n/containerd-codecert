import ContainerdCodeCert.BugInjection.Historical.H9.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Historical.H9

open ContainerdCodeCert.Spec

theorem h9_clean_rejects_witness :
    cdUserFileAdmit true witnessOversizedGroupFile = false := rfl

theorem h9_clean_admits_positive :
    cdUserFileAdmit true positiveGroupFile = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H9
