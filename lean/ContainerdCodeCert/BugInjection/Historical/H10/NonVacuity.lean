import ContainerdCodeCert.BugInjection.Historical.H10.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Historical.H10

open ContainerdCodeCert.Spec

theorem h10_clean_blocks_containerd_witness :
    cdIsReservedLabel witnessContainerdLabel = true := rfl

theorem h10_clean_blocks_cri_witness :
    cdIsReservedLabel witnessCriLabel = true := rfl

theorem h10_clean_allows_positive :
    cdIsReservedLabel positiveUserLabel = false := rfl

end ContainerdCodeCert.BugInjection.Historical.H10
