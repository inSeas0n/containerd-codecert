import ContainerdCodeCert.BugInjection.Mutants.M2.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Mutants.M2

open ContainerdCodeCert.Spec

theorem m2_clean_rejects_oversized_label :
    cdLabelValidate witnessKeyLen witnessValLen = false := rfl

theorem m2_clean_strips_uid_map :
    cdHasSnapLabel .uidMapping (cdFilterSnapshotLabels witnessSnapLabels) = false := rfl

theorem m2_clean_admits_positive_label :
    cdLabelValidate 32 64 = true := rfl

end ContainerdCodeCert.BugInjection.Mutants.M2
