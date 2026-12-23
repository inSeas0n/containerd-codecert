import ContainerdCodeCert.BugInjection.Historical.H7.Witness
import ContainerdCodeCert.Proofs.UnpackArchiveProofs

namespace ContainerdCodeCert.BugInjection.Historical.H7

open ContainerdCodeCert.Spec

theorem h7_clean_bounds_repeated_markers :
    cdOpaqueWalksAfter witnessRepeatCount = 1 := rfl

theorem h7_clean_zero_markers_zero_walks :
    cdOpaqueWalksAfter 0 = 0 := rfl

theorem h7_clean_rejects_dot_whiteout :
    cdWhiteoutTargetSafe [47, 114] [46] = false := rfl

end ContainerdCodeCert.BugInjection.Historical.H7
