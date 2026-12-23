import ContainerdCodeCert.BugInjection.Mutants.M3.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Mutants.M3

open ContainerdCodeCert.Spec

theorem m3_clean_rejects_expired_witness :
    cdGcLeaseKeep witnessLease witnessExpiredNow = false := rfl

theorem m3_clean_admits_active_positive :
    cdGcLeaseKeep witnessLease positiveActiveNow = true := rfl

end ContainerdCodeCert.BugInjection.Mutants.M3
