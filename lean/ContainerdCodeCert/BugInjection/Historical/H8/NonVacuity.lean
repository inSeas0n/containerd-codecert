import ContainerdCodeCert.BugInjection.Historical.H8.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Historical.H8

open ContainerdCodeCert.Spec

theorem h8_clean_rejects_wrap_uid :
    cdWithUserAdmit (.validNonNeg witnessWrapUid) = false := rfl

theorem h8_clean_rejects_errRange :
    cdWithUserAdmit .errRange = false := rfl

theorem h8_clean_admits_positive :
    cdWithUserAdmit (.validNonNeg positiveUid) = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H8
