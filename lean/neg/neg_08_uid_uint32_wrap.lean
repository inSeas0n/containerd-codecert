import ContainerdCodeCert.Spec.OciIsolationSpec
open ContainerdCodeCert.Spec
theorem neg_08_false : cdWithUserAdmit (.validNonNeg 4294967296) = true := by decide
