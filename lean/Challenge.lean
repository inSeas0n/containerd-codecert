/-
  Challenge.lean — Palomar 5-Kernel Axiom-Pinned Headline Verification Surface.
  59 public theorems pinned 1:1 with comparator.json (52 zero-axiom [] + 7 [propext], 0 Classical.choice, 0 Quot.sound).
-/
import ContainerdCodeCert

/-- info: 'ContainerdCodeCert.Proofs.h1_walkAdmit_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h1_walkAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h1_walkAdmit_rejects_over_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h1_walkAdmit_rejects_over_cap
/-- info: 'ContainerdCodeCert.Proofs.h1_walkSys_all_reachable_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h1_walkSys_all_reachable_bounded
/-- info: 'ContainerdCodeCert.Proofs.h1_walkSys_refs_monotone' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h1_walkSys_refs_monotone
/-- info: 'ContainerdCodeCert.Proofs.h2_referrerLabelAdmit_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h2_referrerLabelAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h2_referrerLabelAdmit_rejects_short' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h2_referrerLabelAdmit_rejects_short
/-- info: 'ContainerdCodeCert.Proofs.h3_contentCopyAdmit_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h3_contentCopyAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h3_contentCopyAdmit_rejects_excess' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h3_contentCopyAdmit_rejects_excess
/-- info: 'ContainerdCodeCert.Proofs.h3_contentCopyLimitedBytes_le_rem_succ' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h3_contentCopyLimitedBytes_le_rem_succ
/-- info: 'ContainerdCodeCert.Proofs.h4_prepareExternalHeaders_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h4_prepareExternalHeaders_sound
/-- info: 'ContainerdCodeCert.Proofs.h4_stripSensitiveHeaders_no_auth' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h4_stripSensitiveHeaders_no_auth
/-- info: 'ContainerdCodeCert.Proofs.h4_stripSensitiveHeaders_preserves_accept' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h4_stripSensitiveHeaders_preserves_accept
/-- info: 'ContainerdCodeCert.Proofs.h4_equalAsciiFold_rejects_kelvin_spoof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h4_equalAsciiFold_rejects_kelvin_spoof
/-- info: 'ContainerdCodeCert.Proofs.h4_sameOrigin_rejects_scheme_downgrade' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h4_sameOrigin_rejects_scheme_downgrade
/-- info: 'ContainerdCodeCert.Proofs.h5_archiveJsonAdmit_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h5_archiveJsonAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h5_archiveJsonReadCap_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h5_archiveJsonReadCap_bounded
/-- info: 'ContainerdCodeCert.Proofs.h6_unpackManifestAdmit_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h6_unpackManifestAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h6_unpackSys_all_reachable_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h6_unpackSys_all_reachable_safe
/-- info: 'ContainerdCodeCert.Proofs.h6_unpackSys_refs_monotone' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h6_unpackSys_refs_monotone
/-- info: 'ContainerdCodeCert.Proofs.h7_opaqueSys_all_reachable_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h7_opaqueSys_all_reachable_bounded
/-- info: 'ContainerdCodeCert.Proofs.h7_opaqueWalksAfter_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h7_opaqueWalksAfter_bounded
/-- info: 'ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_confined' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_confined
/-- info: 'ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_rejects_dot' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_rejects_dot
/-- info: 'ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h7_whiteoutTargetSafe_rejects_empty
/-- info: 'ContainerdCodeCert.Proofs.h8_withUserAdmit_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h8_withUserAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h8_resolveUserField_errRange_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h8_resolveUserField_errRange_rejects
/-- info: 'ContainerdCodeCert.Proofs.h8_withUserAdmit_rejects_uint32_wrap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h8_withUserAdmit_rejects_uint32_wrap
/-- info: 'ContainerdCodeCert.Proofs.h9_userFileAdmit_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h9_userFileAdmit_sound
/-- info: 'ContainerdCodeCert.Proofs.h9_userFileAdmit_rejects_over_10mib' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h9_userFileAdmit_rejects_over_10mib
/-- info: 'ContainerdCodeCert.Proofs.h10_not_reserved_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h10_not_reserved_sound
/-- info: 'ContainerdCodeCert.Proofs.h10_isReserved_blocks_containerd_prefix' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h10_isReserved_blocks_containerd_prefix
/-- info: 'ContainerdCodeCert.Proofs.h10_isReserved_blocks_cri_prefix' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h10_isReserved_blocks_cri_prefix
/-- info: 'ContainerdCodeCert.Proofs.h10_filterUntrustedImageLabels_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.h10_filterUntrustedImageLabels_sound
/-- info: 'ContainerdCodeCert.Proofs.m1_identValidate_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m1_identValidate_sound
/-- info: 'ContainerdCodeCert.Proofs.m1_identValidate_length_bounded' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m1_identValidate_length_bounded
/-- info: 'ContainerdCodeCert.Proofs.m1_identValidate_rejects_slash_in_bytes' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m1_identValidate_rejects_slash_in_bytes
/-- info: 'ContainerdCodeCert.Proofs.m2_labelAndSnapshot_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m2_labelAndSnapshot_sound
/-- info: 'ContainerdCodeCert.Proofs.m3_gcLeaseKeep_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m3_gcLeaseKeep_sound
/-- info: 'ContainerdCodeCert.Proofs.m3_gcLeaseKeep_rejects_expired' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.m3_gcLeaseKeep_rejects_expired
/-- info: 'ContainerdCodeCert.Proofs.master_containerd_v244_pull_and_isolation_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.Proofs.master_containerd_v244_pull_and_isolation_safe
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H2.h2_reverted_violates_length_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H2.h2_reverted_violates_length_clause
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H4.h4_reverted_violates_cookie_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H4.h4_reverted_violates_cookie_clause
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H6.h6_reverted_violates_unique_unpack_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H6.h6_reverted_violates_unique_unpack_clause
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H8.h8_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H8.h8_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H8.h8_reverted_violates_errRange_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H8.h8_reverted_violates_errRange_clause
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H9.h9_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H9.h9_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H10.h10_reverted_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H10.h10_reverted_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Historical.H10.h10_reverted_violates_cri_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Historical.H10.h10_reverted_violates_cri_clause
/-- info: 'ContainerdCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Mutants.M2.m2_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Mutants.M2.m2_mutated_violates_spec
/-- info: 'ContainerdCodeCert.BugInjection.Mutants.M2.m2_mutated_violates_snapmap_clause' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Mutants.M2.m2_mutated_violates_snapmap_clause
/-- info: 'ContainerdCodeCert.BugInjection.Mutants.M3.m3_mutated_violates_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in #print axioms ContainerdCodeCert.BugInjection.Mutants.M3.m3_mutated_violates_spec
