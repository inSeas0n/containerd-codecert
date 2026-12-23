import ContainerdCodeCert.BugInjection.Historical.H4.Witness
import ContainerdCodeCert.Proofs.ImageRegistryProofs

namespace ContainerdCodeCert.BugInjection.Historical.H4

open ContainerdCodeCert.Spec

theorem h4_clean_strips_witness_auth :
    cdHasHeader .authorization (cdPrepareExternalHeaders false witnessHeaders) = false := rfl

theorem h4_clean_strips_witness_cookie :
    cdHasHeader .cookie (cdPrepareExternalHeaders false witnessHeaders) = false := rfl

theorem h4_clean_keeps_accept :
    cdHasHeader .accept (cdPrepareExternalHeaders false witnessHeaders) = true := rfl

end ContainerdCodeCert.BugInjection.Historical.H4
