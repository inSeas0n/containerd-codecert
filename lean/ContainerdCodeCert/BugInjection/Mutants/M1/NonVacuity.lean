import ContainerdCodeCert.BugInjection.Mutants.M1.Witness
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.BugInjection.Mutants.M1

open ContainerdCodeCert.Spec

theorem m1_clean_rejects_witness :
    cdIdentValidate witnessTraversal = false := rfl

theorem m1_clean_admits_positive :
    cdIdentValidate positiveIdent = true := rfl

end ContainerdCodeCert.BugInjection.Mutants.M1
