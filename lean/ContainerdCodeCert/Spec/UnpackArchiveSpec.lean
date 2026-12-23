import ContainerdCodeCert.Spec.SecuritySpec

namespace ContainerdCodeCert.Spec

/-! # Tier-2 Models: Repetitive-Manifest Unpack & Opaque-Whiteout Archive Isolation (`H6`–`H7`)

Direct Pure-`Init` models of:
- `H6` (`CVE-2026-156994`): `core/unpack/unpacker.go` (`Unpack` reference budget `MaxReferences = 10_000`
  including multi-config amplification `(configs - 1) * layers` + `unpackedLayers[cfg]` dedup)
- `H7` (`CVE-2026-95838`): `pkg/archive/tar.go` (`applyNaive` `opaqueDirs[dir]` single-walk cache
  + `validateWhiteout` path confinement)
-/

/-! ## H6: Repetitive Manifests Unpacker State Machine (`core/unpack/unpacker.go`) -/

def cdUnpackExtraRefs (numConfigs numLayers : Nat) : Nat :=
  match numConfigs with
  | 0 => 0
  | k + 1 => k * numLayers

def cdUnpackAdmit (seen batch : Nat) : Bool :=
  Nat.ble (seen + batch) CD_MAX_REFERENCES

def cdUnpackManifestAdmit (seen children numConfigs numLayers : Nat) : Bool :=
  cdUnpackAdmit seen children &&
  cdUnpackAdmit (seen + children) (cdUnpackExtraRefs numConfigs numLayers)

structure CdUnpackState where
  refs : Nat
  configUnpacked : Bool
  unpacksForConfig : Nat
  deriving Repr, DecidableEq

inductive CdUnpackStep : CdUnpackState → CdUnpackState → Prop where
  | queueManifest (s : CdUnpackState) (children numConfigs numLayers : Nat)
      (hadmit : cdUnpackManifestAdmit s.refs children numConfigs numLayers = true) :
      CdUnpackStep s {
        refs := s.refs + children + cdUnpackExtraRefs numConfigs numLayers
        configUnpacked := s.configUnpacked
        unpacksForConfig := s.unpacksForConfig
      }
  | handleConfigFirst (s : CdUnpackState) (hfresh : s.configUnpacked = false) :
      CdUnpackStep s {
        refs := s.refs
        configUnpacked := true
        unpacksForConfig := s.unpacksForConfig + 1
      }
  | handleConfigDup (s : CdUnpackState) (hseen : s.configUnpacked = true) :
      CdUnpackStep s s

def cdUnpackSys : ConstellationCore.Protocol.TransSys CdUnpackState where
  init s := s.refs = 0 ∧ s.configUnpacked = false ∧ s.unpacksForConfig = 0
  step := CdUnpackStep

/-! ## H7: Repeated Opaque Whiteout Deduplication & Whiteout Confinement (`pkg/archive/tar.go`) -/

structure CdOpaqueState where
  opaqueSeen : Bool
  walksPerformed : Nat
  deriving Repr, DecidableEq

inductive CdOpaqueStep : CdOpaqueState → CdOpaqueState → Prop where
  | firstOpaque (s : CdOpaqueState) (hfresh : s.opaqueSeen = false) :
      CdOpaqueStep s { opaqueSeen := true, walksPerformed := s.walksPerformed + 1 }
  | repeatOpaque (s : CdOpaqueState) (hseen : s.opaqueSeen = true) :
      CdOpaqueStep s s

def cdOpaqueSys : ConstellationCore.Protocol.TransSys CdOpaqueState where
  init s := s.opaqueSeen = false ∧ s.walksPerformed = 0
  step := CdOpaqueStep

/-- Executable single-directory opaque-marker simulator matching `opaqueDirs[dir]` cache. -/
def cdOpaqueWalksAfter (markerCount : Nat) : Nat :=
  match markerCount with
  | 0 => 0
  | _ + 1 => 1

def cdOpaqueWalkBoundedCheck (markerCount : Nat) : Bool :=
  Nat.ble (cdOpaqueWalksAfter markerCount) 1

/-- Non-empty and non-`"."` check matching `validateWhiteout` (`pkg/archive/tar.go:809-829`). -/
def cdIsNonDotBase (origBase : List Nat) : Bool :=
  match origBase with
  | [] => false
  | b :: rest =>
      match rest with
      | [] => !(Nat.beq b 46)
      | _ :: _ => true

def cdWhiteoutTargetSafe (dirPath origBase : List Nat) : Bool :=
  cdIsNonDotBase origBase &&
  ConstellationCore.ByteSec.pathNormalizedSafe origBase &&
  ConstellationCore.ByteSec.confinedUnderRoot dirPath origBase

end ContainerdCodeCert.Spec
