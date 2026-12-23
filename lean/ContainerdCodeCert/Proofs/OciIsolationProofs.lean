import ContainerdCodeCert.Spec.OciIsolationSpec

namespace ContainerdCodeCert.Proofs

open ContainerdCodeCert.Spec
open ConstellationCore

private theorem nat_le_of_ble_true_o {a b : Nat} (h : Nat.ble a b = true) : a ≤ b :=
  Nat.le_of_ble_eq_true h

/-! ## H8 (`CVE-2024-40635` & `CVE-2026-46680`): OCI `WithUser` No-Overflow & Fail-Closed `ErrRange` -/

theorem h8_resolveUserField_errRange_rejects :
    cdResolveUserField .errRange = .rejectOutOfRange := rfl

theorem h8_resolveUserField_neg_rejects :
    cdResolveUserField .validNeg = .rejectOutOfRange := rfl

theorem h8_withUserAdmit_sound (p : CdParsedInt)
    (h : cdWithUserAdmit p = true) :
    match p with
    | .errRange => False
    | .validNeg => False
    | .validNonNeg n => UidGidNoOverflow true false n
    | .nonNumeric => UidGidNoOverflow false false 0 := by
  cases p with
  | errRange => cases h
  | validNeg => cases h
  | nonNumeric => exact And.intro rfl (Or.inl rfl)
  | validNonNeg n =>
    unfold cdWithUserAdmit cdResolveUserField at h
    cases hble : Nat.ble n CD_MAX_USER_ID with
    | false =>
      simp only [hble] at h
      cases h
    | true =>
      exact And.intro rfl (Or.inr (nat_le_of_ble_true_o hble))

theorem h8_withUserAdmit_rejects_uint32_wrap :
    cdWithUserAdmit (.validNonNeg 4294967296) = false := rfl

theorem h8_withUserAdmit_rejects_maxInt32_succ :
    cdWithUserAdmit (.validNonNeg (CD_MAX_USER_ID + 1)) = false := rfl

theorem h8_withUserAdmit_accepts_maxInt32 :
    cdWithUserAdmit (.validNonNeg CD_MAX_USER_ID) = true := rfl

/-! ## H9 (`CVE-2026-47262`): OCI `/etc/group` & `/etc/passwd` `10 MiB` & Regular-File Cap -/

theorem h9_userFileAdmit_sound (isRegular : Bool) (fileBytes : Nat)
    (h : cdUserFileAdmit isRegular fileBytes = true) :
    UserFileReadSafe isRegular fileBytes := by
  unfold cdUserFileAdmit at h
  have hreg : isRegular = true := CertComb.bool_and_left h
  have h1 : 1 ≤ CD_MAX_USER_FILE_BYTES := Nat.succ_le_succ (Nat.zero_le _)
  have hmul : 1 * fileBytes ≤ CD_MAX_USER_FILE_BYTES :=
    MemLayout.mulFitsBound_sound h1 (CertComb.bool_and_right h)
  rw [Nat.one_mul] at hmul
  exact And.intro hreg hmul

theorem h9_userFileAdmit_rejects_nonregular (fileBytes : Nat) :
    cdUserFileAdmit false fileBytes = false := rfl

theorem h9_userFileAdmit_rejects_over_10mib (isRegular : Bool) (fileBytes : Nat)
    (hover : CD_MAX_USER_FILE_BYTES < fileBytes) :
    cdUserFileAdmit isRegular fileBytes = false := by
  cases h : cdUserFileAdmit isRegular fileBytes with
  | false => rfl
  | true =>
    have hsafe := h9_userFileAdmit_sound isRegular fileBytes h
    exact False.elim (Nat.lt_irrefl CD_MAX_USER_FILE_BYTES (Nat.lt_of_lt_of_le hover hsafe.2))

/-! ## H10 (`CVE-2026-53488`): Reserved Containerd / CRI Label Non-Smuggling (`pkg/labels/validate.go`) -/

theorem h10_not_reserved_sound (key : List Nat)
    (h : cdIsReservedLabel key = false) :
    NoReservedLabelSmuggled
      (ByteSec.isPrefixOf cdReservedPrefixBytes key)
      (ByteSec.isPrefixOf cdCriPrefixBytes key) := by
  unfold cdIsReservedLabel at h
  cases h1 : ByteSec.isPrefixOf cdReservedPrefixBytes key with
  | true =>
    simp only [h1, Bool.true_or] at h
    cases h
  | false =>
    cases h2 : ByteSec.isPrefixOf cdCriPrefixBytes key with
    | true =>
      simp only [h1, h2, Bool.false_or] at h
      cases h
    | false =>
      exact And.intro rfl rfl

theorem h10_isReserved_blocks_containerd_prefix (suffix : List Nat) :
    cdIsReservedLabel (cdReservedPrefixBytes ++ suffix) = true := by
  unfold cdIsReservedLabel
  rw [ByteSec.isPrefixOf_append]
  rfl

theorem h10_isReserved_blocks_cri_prefix (suffix : List Nat) :
    cdIsReservedLabel (cdCriPrefixBytes ++ suffix) = true := by
  unfold cdIsReservedLabel
  rw [ByteSec.isPrefixOf_append]
  cases ByteSec.isPrefixOf cdReservedPrefixBytes (cdCriPrefixBytes ++ suffix) <;> rfl

theorem h10_filterUntrustedImageLabels_sound (keys : List (List Nat)) :
    CertComb.checkAll (fun k => !cdIsReservedLabel k) (cdFilterUntrustedImageLabels keys) = true := by
  induction keys with
  | nil => rfl
  | cons k rest ih =>
    unfold cdFilterUntrustedImageLabels
    cases hres : cdIsReservedLabel k with
    | true =>
      exact ih
    | false =>
      change CertComb.checkAll (fun k => !cdIsReservedLabel k) (k :: cdFilterUntrustedImageLabels rest) = true
      unfold CertComb.checkAll
      rw [hres]
      exact ih

/-! ## M1: Identifier Path-Component & Length Validation (`pkg/identifiers/validate.go`) -/

private theorem cdIdentScan_all_allowed (prevSep : Bool) (bs : List Nat)
    (h : cdIdentScan prevSep bs = true) :
    CertComb.checkAll cdIsIdentAllowed bs = true := by
  induction bs generalizing prevSep with
  | nil => rfl
  | cons b rest ih =>
    unfold cdIdentScan at h
    unfold CertComb.checkAll cdIsIdentAllowed
    cases ha : cdIsIdentAlnum b with
    | true =>
      simp only [ha] at h ⊢
      exact ih false h
    | false =>
      simp only [ha] at h ⊢
      cases hs : cdIsIdentSep b with
      | false =>
        simp only [hs] at h
        cases h
      | true =>
        simp only [hs] at h ⊢
        cases prevSep with
        | true => cases h
        | false => exact ih true h

theorem m1_identValidate_length_bounded (bs : List Nat)
    (h : cdIdentValidate bs = true) :
    1 ≤ bs.length ∧ bs.length ≤ CD_MAX_IDENTIFIER_LEN := by
  cases bs with
  | nil => cases h
  | cons b rest =>
    unfold cdIdentValidate at h
    have hlen : Nat.ble (1 + rest.length) CD_MAX_IDENTIFIER_LEN = true :=
      CertComb.bool_and_left (CertComb.bool_and_left h)
    have hle : 1 + rest.length ≤ CD_MAX_IDENTIFIER_LEN := nat_le_of_ble_true_o hlen
    have hlen_eq : (b :: rest).length = 1 + rest.length := by
      rw [List.length_cons, Nat.add_comm]
    rw [hlen_eq]
    exact And.intro (Nat.le_add_right 1 rest.length) hle

theorem m1_identValidate_all_allowed (bs : List Nat)
    (h : cdIdentValidate bs = true) :
    CertComb.checkAll cdIsIdentAllowed bs = true := by
  cases bs with
  | nil => cases h
  | cons b rest =>
    unfold cdIdentValidate at h
    have halnum : cdIsIdentAlnum b = true := CertComb.bool_and_right (CertComb.bool_and_left h)
    have hscan : cdIdentScan false rest = true := CertComb.bool_and_right h
    unfold CertComb.checkAll cdIsIdentAllowed
    simp only [halnum, Bool.true_or, Bool.true_and]
    exact cdIdentScan_all_allowed false rest hscan

private theorem cdIsIdentAllowed_rejects_slash : cdIsIdentAllowed 47 = false := rfl
private theorem cdIsIdentAllowed_rejects_backslash : cdIsIdentAllowed 92 = false := rfl
private theorem cdIsIdentAllowed_rejects_null : cdIsIdentAllowed 0 = false := rfl

theorem m1_identValidate_rejects_slash_in_bytes (bs : List Nat)
    (h : cdIdentValidate bs = true) :
    ∀ b, b ∈ bs → b ≠ 47 ∧ b ≠ 92 ∧ b ≠ 0 := by
  have hall := CertComb.checkAll_sound cdIsIdentAllowed bs (m1_identValidate_all_allowed bs h)
  intro b hmem
  have hok := hall b hmem
  refine And.intro ?_ (And.intro ?_ ?_)
  · intro heq; rw [heq] at hok; cases hok
  · intro heq; rw [heq] at hok; cases hok
  · intro heq; rw [heq] at hok; cases hok

private theorem cdIsIdentAlnum_implies_not_sep (b : Nat) (h : cdIsIdentAlnum b = true) :
    cdIsIdentSep b = false := by
  unfold cdIsIdentAlnum at h
  unfold cdIsIdentSep
  cases h46 : Nat.beq b 46 with
  | true =>
    have hb : b = 46 := Nat.eq_of_beq_eq_true h46
    rw [hb] at h; cases h
  | false =>
    cases h95 : Nat.beq b 95 with
    | true =>
      have hb : b = 95 := Nat.eq_of_beq_eq_true h95
      rw [hb] at h; cases h
    | false =>
      cases h45 : Nat.beq b 45 with
      | true =>
        have hb : b = 45 := Nat.eq_of_beq_eq_true h45
        rw [hb] at h; cases h
      | false => rfl

private theorem cdIdentScan_no_double_sep (prevSep : Bool) (bs : List Nat)
    (h : cdIdentScan prevSep bs = true) :
    cdNoDoubleSep prevSep bs = true := by
  induction bs generalizing prevSep with
  | nil => rfl
  | cons b rest ih =>
    unfold cdIdentScan at h
    unfold cdNoDoubleSep
    cases ha : cdIsIdentAlnum b with
    | true =>
      simp only [ha] at h
      have hns := cdIsIdentAlnum_implies_not_sep b ha
      rw [hns]
      exact ih false h
    | false =>
      simp only [ha] at h
      cases hs : cdIsIdentSep b with
      | false =>
        simp only [hs] at h
        cases h
      | true =>
        simp only [hs] at h ⊢
        cases prevSep with
        | true => cases h
        | false => exact ih true h

private theorem cdIdentScan_ends_non_sep (b0 : Nat) (rest : List Nat) (prevSep : Bool)
    (h0 : prevSep = false → cdIsIdentSep b0 = false)
    (hscan : cdIdentScan prevSep rest = true) :
    cdEndsNonSep (b0 :: rest) = true := by
  induction rest generalizing b0 prevSep with
  | nil =>
    unfold cdIdentScan at hscan
    cases prevSep with
    | true => cases hscan
    | false =>
      unfold cdEndsNonSep
      rw [h0 rfl]
      rfl
  | cons b1 rest' ih =>
    unfold cdIdentScan at hscan
    unfold cdEndsNonSep
    cases ha : cdIsIdentAlnum b1 with
    | true =>
      simp only [ha] at hscan
      exact ih b1 false (fun _ => cdIsIdentAlnum_implies_not_sep b1 ha) hscan
    | false =>
      simp only [ha] at hscan
      cases hs : cdIsIdentSep b1 with
      | false =>
        simp only [hs] at hscan
        cases hscan
      | true =>
        simp only [hs] at hscan
        cases prevSep with
        | true => cases hscan
        | false => exact ih b1 true (fun h => Bool.noConfusion h) hscan

theorem m1_identValidate_sound (bs : List Nat)
    (h : cdIdentValidate bs = true) :
    IdentifierSafe bs.length
      (CertComb.checkAll cdIsIdentAllowed bs)
      (cdNoEdgeSep bs)
      (cdNoDoubleSep false bs) := by
  have hlen := m1_identValidate_length_bounded bs h
  have hall := m1_identValidate_all_allowed bs h
  cases bs with
  | nil => cases h
  | cons b rest =>
    unfold cdIdentValidate at h
    have halnum : cdIsIdentAlnum b = true := CertComb.bool_and_right (CertComb.bool_and_left h)
    have hscan : cdIdentScan false rest = true := CertComb.bool_and_right h
    have hns : cdIsIdentSep b = false := cdIsIdentAlnum_implies_not_sep b halnum
    have hedge : cdNoEdgeSep (b :: rest) = true := by
      unfold cdNoEdgeSep
      dsimp only
      rw [hns]
      exact cdIdentScan_ends_non_sep b rest false (fun _ => hns) hscan
    have hnodbl : cdNoDoubleSep false (b :: rest) = true := by
      unfold cdNoDoubleSep
      rw [hns]
      exact cdIdentScan_no_double_sep false rest hscan
    exact And.intro hlen.1 (And.intro hlen.2 (And.intro hall (And.intro hedge hnodbl)))

theorem m1_identValidate_rejects_dotdot :
    cdIdentValidate [46, 46] = false := rfl

theorem m1_identValidate_rejects_nested_dotdot :
    cdIdentValidate [97, 46, 46, 98] = false := rfl

/-! ## M2: Label `4096 B` Cap & Snapshot UID/GID Mapping Strip (`pkg/labels/validate.go`, `core/unpack/unpacker.go`) -/

theorem m2_filterSnapshotLabels_no_uidMap (ks : List CdSnapLabelKind) :
    cdHasSnapLabel .uidMapping (cdFilterSnapshotLabels ks) = false := by
  induction ks with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | uidMapping => exact ih
    | gidMapping => exact ih
    | userAnnotation => exact ih

theorem m2_filterSnapshotLabels_no_gidMap (ks : List CdSnapLabelKind) :
    cdHasSnapLabel .gidMapping (cdFilterSnapshotLabels ks) = false := by
  induction ks with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | uidMapping => exact ih
    | gidMapping => exact ih
    | userAnnotation => exact ih

theorem m2_labelAndSnapshot_sound (keyLen valLen : Nat) (ks : List CdSnapLabelKind)
    (h : cdLabelValidate keyLen valLen = true) :
    let out := cdFilterSnapshotLabels ks
    LabelAndSnapshotSafe keyLen valLen
      (cdHasSnapLabel .uidMapping out)
      (cdHasSnapLabel .gidMapping out) :=
  And.intro (nat_le_of_ble_true_o h)
    (And.intro (m2_filterSnapshotLabels_no_uidMap ks) (m2_filterSnapshotLabels_no_gidMap ks))

theorem m2_labelValidate_rejects_4097 :
    cdLabelValidate 100 3997 = false := rfl

/-! ## M3: Metadata GC Lease Expiration Liveness (`core/metadata/gc.go` via `ConstellationCore.Consensus`) -/

theorem m3_gcLeaseKeep_sound (st : Consensus.LeaseState) (now : Nat)
    (h : cdGcLeaseKeep st now = true) :
    GcLeaseRetainedSafe st now :=
  Consensus.leaseActive_sound st now h

theorem m3_gcLeaseKeep_rejects_expired (st : Consensus.LeaseState) (now : Nat)
    (hexp : st.grantTick + st.ttl ≤ now) :
    cdGcLeaseKeep st now = false :=
  Consensus.lease_expired_after_ttl st now hexp

theorem m3_gcLeaseKeep_rejects_revoked (st : Consensus.LeaseState) (now : Nat)
    (hrev : st.revoked = true) :
    cdGcLeaseKeep st now = false :=
  Consensus.lease_revoked_inactive st now hrev

end ContainerdCodeCert.Proofs
