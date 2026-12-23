import ContainerdCodeCert.Spec.OciIsolationSpec
open ContainerdCodeCert.Spec
theorem neg_10_false : cdGcLeaseKeep { grantTick := 100, ttl := 60, revoked := false } 160 = true := by decide
