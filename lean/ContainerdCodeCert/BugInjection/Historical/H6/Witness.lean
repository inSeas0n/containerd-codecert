import ContainerdCodeCert.Spec.UnpackArchiveSpec

namespace ContainerdCodeCert.BugInjection.Historical.H6

open ContainerdCodeCert.Spec
open ConstellationCore

/-- Reverted pre-v2.4.4 `Unpacker.Unpack` transition system: omits `admit` reference cap AND
    omits `unpackedLayers[cfg]` deduplication (every shared-config manifest increments `unpacksForConfig`). -/
inductive CdUnpackStepReverted : CdUnpackState → CdUnpackState → Prop where
  | queueManifestUnbounded (s : CdUnpackState) (children numConfigs numLayers : Nat) :
      CdUnpackStepReverted s {
        refs := s.refs + children + cdUnpackExtraRefs numConfigs numLayers
        configUnpacked := s.configUnpacked
        unpacksForConfig := s.unpacksForConfig
      }
  | handleConfigUnbounded (s : CdUnpackState) :
      CdUnpackStepReverted s {
        refs := s.refs
        configUnpacked := true
        unpacksForConfig := s.unpacksForConfig + 1
      }

def cdUnpackSysReverted : Protocol.TransSys CdUnpackState where
  init s := s.refs = 0 ∧ s.configUnpacked = false ∧ s.unpacksForConfig = 0
  step := CdUnpackStepReverted

def initUnpackState : CdUnpackState :=
  { refs := 0, configUnpacked := false, unpacksForConfig := 0 }

def positiveChildren : Nat := 5
def positiveConfigs : Nat := 1
def positiveLayers : Nat := 4

end ContainerdCodeCert.BugInjection.Historical.H6
