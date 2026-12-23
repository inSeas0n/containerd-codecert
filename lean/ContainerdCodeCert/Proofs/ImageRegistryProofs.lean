import ContainerdCodeCert.Spec.ImageRegistrySpec

namespace ContainerdCodeCert.Proofs

open ContainerdCodeCert.Spec
open ConstellationCore

private theorem nat_le_of_ble_true {a b : Nat} (h : Nat.ble a b = true) : a ≤ b :=
  Nat.le_of_ble_eq_true h

private theorem nat_eq_of_beq_true {a b : Nat} (h : Nat.beq a b = true) : a = b :=
  Nat.eq_of_beq_eq_true h

/-! ## H1 (`CVE-2026-53493`): OCI Index Graph Traversal Bound (`core/images/handlers.go`) -/

theorem h1_walkAdmit_sound (seen batch : Nat)
    (h : cdWalkAdmit seen batch = true) :
    GraphRefBounded seen batch :=
  nat_le_of_ble_true h

theorem h1_walkAdmit_rejects_over_cap (seen batch : Nat)
    (h : CD_MAX_REFERENCES < seen + batch) :
    cdWalkAdmit seen batch = false := by
  unfold cdWalkAdmit
  cases hble : Nat.ble (seen + batch) CD_MAX_REFERENCES with
  | false => rfl
  | true =>
    have hle := nat_le_of_ble_true hble
    exact False.elim (Nat.lt_irrefl CD_MAX_REFERENCES (Nat.lt_of_lt_of_le h hle))

theorem h1_walkSys_all_reachable_bounded :
    ∀ s, Protocol.Reachable cdWalkSys s → s.refs ≤ CD_MAX_REFERENCES := by
  apply Protocol.inv_holds_all_reachable cdWalkSys (fun s => s.refs ≤ CD_MAX_REFERENCES)
  refine And.intro ?_ ?_
  · intro s hinit
    rw [hinit]
    exact Nat.zero_le CD_MAX_REFERENCES
  · intro s s' _ hstep
    cases hstep with
    | admitBatch batch hadmit =>
      exact nat_le_of_ble_true hadmit

theorem h1_walkSys_refs_monotone :
    ∀ s s', Protocol.ReachableFrom cdWalkSys s s' → s.refs ≤ s'.refs := by
  apply Protocol.epoch_mono_reachable cdWalkSys (fun s => s.refs)
  intro s s' hstep
  cases hstep with
  | admitBatch batch _ =>
    exact Nat.le_add_right s.refs batch

/-! ## H2 (`CVE-2026-95839`): Referrer Label Digest Truncation Safety (`core/images/handlers.go`) -/

theorem h2_referrerLabelAdmit_sound (validDigest : Bool) (encodedLen : Nat)
    (h : cdReferrerLabelAdmit validDigest encodedLen = true) :
    ReferrerDigestSliceSafe validDigest encodedLen := by
  unfold cdReferrerLabelAdmit at h
  have hv : validDigest = true := CertComb.bool_and_left h
  have hs : ByteSec.sliceInBounds 0 CD_REFERRER_DIGEST_LEN encodedLen = true :=
    CertComb.bool_and_right h
  have hle : 0 + CD_REFERRER_DIGEST_LEN ≤ encodedLen :=
    (ByteSec.sliceInBounds_sound 0 CD_REFERRER_DIGEST_LEN encodedLen hs).2.2
  rw [Nat.zero_add] at hle
  exact And.intro hv hle

theorem h2_referrerLabelAdmit_rejects_invalid (encodedLen : Nat) :
    cdReferrerLabelAdmit false encodedLen = false := rfl

theorem h2_referrerLabelAdmit_rejects_short (validDigest : Bool) (encodedLen : Nat)
    (hshort : encodedLen < CD_REFERRER_DIGEST_LEN) :
    cdReferrerLabelAdmit validDigest encodedLen = false := by
  cases h : cdReferrerLabelAdmit validDigest encodedLen with
  | false => rfl
  | true =>
    have hsafe := h2_referrerLabelAdmit_sound validDigest encodedLen h
    exact False.elim (Nat.lt_irrefl encodedLen (Nat.lt_of_lt_of_le hshort hsafe.2))

/-! ## H3 (`CVE-2026-154489`): Content Store Bounded Layer Stream (`core/content/helpers.go`) -/

theorem h3_contentCopyAdmit_rejects_invalidNeg (offset streamAvail : Nat) :
    cdContentCopyAdmit .invalidNeg offset streamAvail = false := rfl

theorem h3_contentCopyAdmit_sound (expected offset streamAvail : Nat)
    (h : cdContentCopyAdmit (.exact expected) offset streamAvail = true) :
    ContentCopyBounded true offset expected streamAvail := by
  unfold cdContentCopyAdmit at h
  have hslice : ByteSec.sliceInBounds offset 0 expected = true := CertComb.bool_and_left h
  have heq : Nat.beq streamAvail (expected - offset) = true := CertComb.bool_and_right h
  have hle : offset + 0 ≤ expected := (ByteSec.sliceInBounds_sound offset 0 expected hslice).2.2
  rw [Nat.add_zero] at hle
  exact Or.inr (And.intro hle (nat_eq_of_beq_true heq))

theorem h3_contentCopyAdmit_rejects_excess (expected offset streamAvail : Nat)
    (hexcess : expected - offset < streamAvail) :
    cdContentCopyAdmit (.exact expected) offset streamAvail = false := by
  cases h : cdContentCopyAdmit (.exact expected) offset streamAvail with
  | false => rfl
  | true =>
    have hsound := h3_contentCopyAdmit_sound expected offset streamAvail h
    cases hsound with
    | inl hfalse => cases hfalse
    | inr hpair =>
      rw [hpair.2] at hexcess
      exact False.elim (Nat.lt_irrefl (expected - offset) hexcess)

theorem h3_contentCopyLimitedBytes_le_rem_succ (expected offset streamAvail : Nat) :
    cdContentCopyLimitedBytes expected offset streamAvail ≤ (expected - offset) + 1 := by
  unfold cdContentCopyLimitedBytes
  cases hble : Nat.ble streamAvail (expected - offset + 1) with
  | true =>
    simp only [hble]
    exact nat_le_of_ble_true hble
  | false =>
    simp only [hble]
    exact Nat.le_refl _

/-! ## H4 (`CVE-2026-53490`): Cross-Origin Credential Stripping & ASCII-Only Folding (`core/remotes/docker/fetcher.go`) -/

theorem h4_stripSensitiveHeaders_no_auth (hdrs : List CdHeaderName) :
    cdHasHeader .authorization (cdStripSensitiveHeaders hdrs) = false := by
  induction hdrs with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | authorization => exact ih
    | proxyAuthorization => exact ih
    | cookie => exact ih
    | cookie2 => exact ih
    | accept => exact ih
    | userAgent => exact ih

theorem h4_stripSensitiveHeaders_no_proxyAuth (hdrs : List CdHeaderName) :
    cdHasHeader .proxyAuthorization (cdStripSensitiveHeaders hdrs) = false := by
  induction hdrs with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | authorization => exact ih
    | proxyAuthorization => exact ih
    | cookie => exact ih
    | cookie2 => exact ih
    | accept => exact ih
    | userAgent => exact ih

theorem h4_stripSensitiveHeaders_no_cookie (hdrs : List CdHeaderName) :
    cdHasHeader .cookie (cdStripSensitiveHeaders hdrs) = false := by
  induction hdrs with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | authorization => exact ih
    | proxyAuthorization => exact ih
    | cookie => exact ih
    | cookie2 => exact ih
    | accept => exact ih
    | userAgent => exact ih

theorem h4_stripSensitiveHeaders_no_cookie2 (hdrs : List CdHeaderName) :
    cdHasHeader .cookie2 (cdStripSensitiveHeaders hdrs) = false := by
  induction hdrs with
  | nil => rfl
  | cons k rest ih =>
    cases k with
    | authorization => exact ih
    | proxyAuthorization => exact ih
    | cookie => exact ih
    | cookie2 => exact ih
    | accept => exact ih
    | userAgent => exact ih

theorem h4_stripSensitiveHeaders_preserves_accept (hdrs : List CdHeaderName)
    (h : cdHasHeader .accept hdrs = true) :
    cdHasHeader .accept (cdStripSensitiveHeaders hdrs) = true := by
  induction hdrs with
  | nil => cases h
  | cons k rest ih =>
    cases k with
    | authorization => exact ih h
    | proxyAuthorization => exact ih h
    | cookie => exact ih h
    | cookie2 => exact ih h
    | accept => rfl
    | userAgent => exact ih h

theorem h4_prepareExternalHeaders_sound (sameOrigin : Bool) (hdrs : List CdHeaderName) :
    let out := cdPrepareExternalHeaders sameOrigin hdrs
    ExternalUrlCredsSafe sameOrigin
      (cdHasHeader .authorization out)
      (cdHasHeader .proxyAuthorization out)
      (cdHasHeader .cookie out)
      (cdHasHeader .cookie2 out) := by
  cases sameOrigin with
  | true => exact Or.inl rfl
  | false =>
    exact Or.inr (And.intro
      (h4_stripSensitiveHeaders_no_auth hdrs)
      (And.intro
        (h4_stripSensitiveHeaders_no_proxyAuth hdrs)
        (And.intro
          (h4_stripSensitiveHeaders_no_cookie hdrs)
          (h4_stripSensitiveHeaders_no_cookie2 hdrs))))

theorem h4_equalAsciiFold_rejects_kelvin_spoof :
    cdEqualAsciiFold [226, 132, 170] [107] = false := rfl

theorem h4_sameOrigin_rejects_scheme_downgrade (host : List Nat) :
    cdSameOrigin .http .https host host 0 0 = false := rfl

theorem h4_sameOrigin_rejects_port_mismatch (host : List Nat) :
    cdSameOrigin .https .https host host 8443 443 = false := by
  unfold cdSameOrigin cdSchemeEq cdEffectivePort
  cases cdEqualAsciiFold host host <;> rfl

/-! ## H5 (`CVE-2023-25153`): OCI Image Archive JSON 20 MiB Bound (`core/images/archive/importer.go`) -/

theorem h5_archiveJsonAdmit_sound (jsonBytes : Nat)
    (h : cdArchiveJsonAdmit jsonBytes = true) :
    ArchiveJsonBounded jsonBytes := by
  unfold cdArchiveJsonAdmit at h
  have h1 : 1 ≤ CD_ARCHIVE_JSON_LIMIT := Nat.succ_le_succ (Nat.zero_le _)
  have hmul : 1 * jsonBytes ≤ CD_ARCHIVE_JSON_LIMIT := MemLayout.mulFitsBound_sound h1 h
  rw [Nat.one_mul] at hmul
  exact hmul

theorem h5_archiveJsonReadCap_bounded (jsonBytes : Nat) :
    ArchiveJsonBounded (cdArchiveJsonReadCap jsonBytes) := by
  unfold ArchiveJsonBounded cdArchiveJsonReadCap
  cases hble : Nat.ble jsonBytes CD_ARCHIVE_JSON_LIMIT with
  | true =>
    change (if true = true then jsonBytes else CD_ARCHIVE_JSON_LIMIT) ≤ CD_ARCHIVE_JSON_LIMIT
    exact nat_le_of_ble_true hble
  | false =>
    change (if false = true then jsonBytes else CD_ARCHIVE_JSON_LIMIT) ≤ CD_ARCHIVE_JSON_LIMIT
    exact Nat.le_refl CD_ARCHIVE_JSON_LIMIT

theorem h5_archiveJsonAdmit_rejects_over_20mib (jsonBytes : Nat)
    (hover : CD_ARCHIVE_JSON_LIMIT < jsonBytes) :
    cdArchiveJsonAdmit jsonBytes = false := by
  cases h : cdArchiveJsonAdmit jsonBytes with
  | false => rfl
  | true =>
    have hle := h5_archiveJsonAdmit_sound jsonBytes h
    exact False.elim (Nat.lt_irrefl CD_ARCHIVE_JSON_LIMIT (Nat.lt_of_lt_of_le hover hle))

end ContainerdCodeCert.Proofs
