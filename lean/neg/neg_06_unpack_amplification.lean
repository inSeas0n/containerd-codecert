import ContainerdCodeCert.Spec.UnpackArchiveSpec
open ContainerdCodeCert.Spec
theorem neg_06_false : cdUnpackManifestAdmit 0 200 101 100 = true := by decide
