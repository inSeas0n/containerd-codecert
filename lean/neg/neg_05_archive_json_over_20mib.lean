import ContainerdCodeCert.Spec.ImageRegistrySpec
open ContainerdCodeCert.Spec
theorem neg_05_false : cdArchiveJsonAdmit (CD_ARCHIVE_JSON_LIMIT + 1) = true := by decide
