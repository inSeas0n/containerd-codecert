import ContainerdCodeCert.Spec.OciIsolationSpec
open ContainerdCodeCert.Spec
theorem neg_09_false : cdIsReservedLabel (cdReservedPrefixBytes ++ [120]) = false := by decide
