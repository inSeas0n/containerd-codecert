import ContainerdCodeCert.Spec.UnpackArchiveSpec

namespace ContainerdCodeCert.Proofs

open ContainerdCodeCert.Spec
open ConstellationCore

private theorem nat_le_of_ble_true_u {a b : Nat} (h : Nat.ble a b = true) : a ≤ b :=
  Nat.le_of_ble_eq_true h

/-! ## H6 (`CVE-2026-156994`): Repetitive Manifests Unpacker Boundedness & Unique Unpack (`core/unpack/unpacker.go`) -/

theorem h6_unpackManifestAdmit_sound (seen children numConfigs numLayers : Nat)
    (h : cdUnpackManifestAdmit seen children numConfigs numLayers = true) :
    seen + children + cdUnpackExtraRefs numConfigs numLayers ≤ CD_MAX_REFERENCES := by
  unfold cdUnpackManifestAdmit at h
  have h2 : cdUnpackAdmit (seen + children) (cdUnpackExtraRefs numConfigs numLayers) = true :=
    CertComb.bool_and_right h
  exact nat_le_of_ble_true_u h2

theorem h6_unpackSys_inv_holds :
    ∀ s, Protocol.Reachable cdUnpackSys s →
      s.refs ≤ CD_MAX_REFERENCES ∧
      ((s.configUnpacked = false ∧ s.unpacksForConfig = 0) ∨
       (s.configUnpacked = true ∧ s.unpacksForConfig = 1)) := by
  apply Protocol.inv_holds_all_reachable cdUnpackSys
    (fun s => s.refs ≤ CD_MAX_REFERENCES ∧
      ((s.configUnpacked = false ∧ s.unpacksForConfig = 0) ∨
       (s.configUnpacked = true ∧ s.unpacksForConfig = 1)))
  refine And.intro ?_ ?_
  · intro s hinit
    exact And.intro
      (by rw [hinit.1]; exact Nat.zero_le CD_MAX_REFERENCES)
      (Or.inl (And.intro hinit.2.1 hinit.2.2))
  · intro s s' hinv hstep
    cases hstep with
    | queueManifest children numConfigs numLayers hadmit =>
      exact And.intro (h6_unpackManifestAdmit_sound s.refs children numConfigs numLayers hadmit) hinv.2
    | handleConfigFirst hfresh =>
      cases hinv.2 with
      | inl hzero =>
        exact And.intro hinv.1 (Or.inr (And.intro rfl (by rw [hzero.2])))
      | inr hone =>
        rw [hfresh] at hone
        cases hone.1
    | handleConfigDup _ =>
      exact hinv

theorem h6_unpackSys_all_reachable_safe :
    ∀ s, Protocol.Reachable cdUnpackSys s →
      UnpackBoundedUnique s.refs s.unpacksForConfig := by
  intro s hreach
  have hinv := h6_unpackSys_inv_holds s hreach
  cases hinv.2 with
  | inl hzero =>
    exact And.intro hinv.1 (by rw [hzero.2]; exact Nat.zero_le 1)
  | inr hone =>
    exact And.intro hinv.1 (by rw [hone.2]; exact Nat.le_refl 1)

theorem h6_unpackSys_refs_monotone :
    ∀ s s', Protocol.ReachableFrom cdUnpackSys s s' → s.refs ≤ s'.refs := by
  apply Protocol.epoch_mono_reachable cdUnpackSys (fun s => s.refs)
  intro s s' hstep
  cases hstep with
  | queueManifest children numConfigs numLayers _ =>
    exact Nat.le_trans (Nat.le_add_right s.refs children)
      (Nat.le_add_right (s.refs + children) (cdUnpackExtraRefs numConfigs numLayers))
  | handleConfigFirst _ => exact Nat.le_refl s.refs
  | handleConfigDup _ => exact Nat.le_refl s.refs

/-! ## H7 (`CVE-2026-95838`): Opaque Whiteout Single-Walk Idempotence & Confinement (`pkg/archive/tar.go`) -/

theorem h7_opaqueSys_inv_holds :
    ∀ s, Protocol.Reachable cdOpaqueSys s →
      (s.opaqueSeen = false ∧ s.walksPerformed = 0) ∨
      (s.opaqueSeen = true ∧ s.walksPerformed = 1) := by
  apply Protocol.inv_holds_all_reachable cdOpaqueSys
    (fun s => (s.opaqueSeen = false ∧ s.walksPerformed = 0) ∨
              (s.opaqueSeen = true ∧ s.walksPerformed = 1))
  refine And.intro ?_ ?_
  · intro s hinit
    exact Or.inl hinit
  · intro s s' hinv hstep
    cases hstep with
    | firstOpaque hfresh =>
      cases hinv with
      | inl hzero =>
        exact Or.inr (And.intro rfl (by rw [hzero.2]))
      | inr hone =>
        rw [hfresh] at hone
        cases hone.1
    | repeatOpaque _ =>
      exact hinv

theorem h7_opaqueSys_all_reachable_bounded :
    ∀ s, Protocol.Reachable cdOpaqueSys s → OpaqueWhiteoutOnce s.walksPerformed := by
  intro s hreach
  cases h7_opaqueSys_inv_holds s hreach with
  | inl hzero => rw [hzero.2]; exact Nat.zero_le 1
  | inr hone => rw [hone.2]; exact Nat.le_refl 1

theorem h7_opaqueWalksAfter_reachable (n : Nat) :
    ∃ s, Protocol.Reachable cdOpaqueSys s ∧ s.walksPerformed = cdOpaqueWalksAfter n := by
  cases n with
  | zero =>
    exact ⟨{ opaqueSeen := false, walksPerformed := 0 },
      Protocol.Reachable.init (And.intro rfl rfl), rfl⟩
  | succ k =>
    have h0 : Protocol.Reachable cdOpaqueSys { opaqueSeen := false, walksPerformed := 0 } :=
      Protocol.Reachable.init (And.intro rfl rfl)
    have h1 : Protocol.Reachable cdOpaqueSys { opaqueSeen := true, walksPerformed := 1 } :=
      Protocol.Reachable.step h0 (CdOpaqueStep.firstOpaque { opaqueSeen := false, walksPerformed := 0 } rfl)
    exact ⟨{ opaqueSeen := true, walksPerformed := 1 }, h1, rfl⟩

theorem h7_opaqueWalksAfter_bounded (n : Nat) :
    OpaqueWhiteoutOnce (cdOpaqueWalksAfter n) := by
  have ⟨s, hr, heq⟩ := h7_opaqueWalksAfter_reachable n
  rw [← heq]
  exact h7_opaqueSys_all_reachable_bounded s hr

theorem h7_whiteoutTargetSafe_confined (dirPath origBase : List Nat)
    (h : cdWhiteoutTargetSafe dirPath origBase = true) :
    ByteSec.hasDotDotSeg origBase = false ∧
    ByteSec.isPrefixOf dirPath (ByteSec.joinPath dirPath origBase) = true := by
  unfold cdWhiteoutTargetSafe at h
  have h12 : (cdIsNonDotBase origBase && ByteSec.pathNormalizedSafe origBase) = true :=
    CertComb.bool_and_left h
  have hnorm : ByteSec.pathNormalizedSafe origBase = true := CertComb.bool_and_right h12
  have hconf : ByteSec.confinedUnderRoot dirPath origBase = true := CertComb.bool_and_right h
  exact And.intro
    (ByteSec.pathNormalizedSafe_no_dotdot origBase hnorm)
    (ByteSec.confinedUnderRoot_sound dirPath origBase hconf).2.1

theorem h7_whiteoutTargetSafe_rejects_dotdot (dirPath : List Nat) :
    cdWhiteoutTargetSafe dirPath [46, 46] = false := rfl

theorem h7_whiteoutTargetSafe_rejects_dot (dirPath : List Nat) :
    cdWhiteoutTargetSafe dirPath [46] = false := rfl

theorem h7_whiteoutTargetSafe_rejects_empty (dirPath : List Nat) :
    cdWhiteoutTargetSafe dirPath [] = false := rfl

end ContainerdCodeCert.Proofs
