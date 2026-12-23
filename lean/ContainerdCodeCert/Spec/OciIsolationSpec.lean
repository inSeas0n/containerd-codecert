import ContainerdCodeCert.Spec.SecuritySpec

namespace ContainerdCodeCert.Spec

/-! # Tier-2 Models: OCI UID/GID Isolation, User-File Caps, Labels, Identifiers & GC Leases (`H8`–`H10`, `M1`–`M3`)

Direct Pure-`Init` models of:
- `H8` (`CVE-2024-40635` & `CVE-2026-46680`): `pkg/oci/spec_opts.go` (`WithUser` `0..MaxInt32` & `ErrRange` rejection)
- `H9` (`CVE-2026-47262`): `pkg/oci/spec_opts.go` (`wrapUserFile` regular-file & `10 MiB` cap)
- `H10` (`CVE-2026-53488`): `pkg/labels/validate.go` (`IsReserved` blocking `containerd.io/` & `io.cri-containerd`)
- `M1`: `pkg/identifiers/validate.go` (`Validate`: `1..76` bytes, `[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*`)
- `M2`: `pkg/labels/validate.go` (`Validate`: `4096 B` cap) & `core/unpack/unpacker.go` (`layerSnapshotLabels`)
- `M3`: `core/metadata/gc.go` (`isExpiredImage` / lease `expThreshold.After(exp)`) via `ConstellationCore.Consensus.LeaseState`
-/

/-! ## H8: OCI `WithUser` UID/GID Bounds & `ErrRange` Fail-Closed (`pkg/oci/spec_opts.go`) -/

inductive CdParsedInt where
  | nonNumeric
  | errRange
  | validNeg
  | validNonNeg (n : Nat)
  deriving Repr, DecidableEq

inductive CdUserAction where
  | rejectOutOfRange
  | setNumericId (n : Nat)
  | lookupUsername
  deriving Repr, DecidableEq

def cdResolveUserField (p : CdParsedInt) : CdUserAction :=
  match p with
  | .errRange => .rejectOutOfRange
  | .validNeg => .rejectOutOfRange
  | .validNonNeg n =>
      if Nat.ble n CD_MAX_USER_ID then .setNumericId n else .rejectOutOfRange
  | .nonNumeric => .lookupUsername

def cdWithUserAdmit (p : CdParsedInt) : Bool :=
  match cdResolveUserField p with
  | .rejectOutOfRange => false
  | .setNumericId _ => true
  | .lookupUsername => true

/-! ## H9: OCI `/etc/passwd` & `/etc/group` Regular-File & `10 MiB` Cap (`pkg/oci/spec_opts.go`) -/

def cdUserFileAdmit (isRegular : Bool) (fileBytes : Nat) : Bool :=
  isRegular && ConstellationCore.MemLayout.mulFitsBound 1 fileBytes CD_MAX_USER_FILE_BYTES

/-! ## H10: Reserved Containerd / CRI Label Prefix Smuggling (`pkg/labels/validate.go`) -/

-- ASCII bytes for "containerd.io/" (14 bytes) and "io.cri-containerd" (17 bytes)
def cdReservedPrefixBytes : List Nat :=
  [99, 111, 110, 116, 97, 105, 110, 101, 114, 100, 46, 105, 111, 47]

def cdCriPrefixBytes : List Nat :=
  [105, 111, 46, 99, 114, 105, 45, 99, 111, 110, 116, 97, 105, 110, 101, 114, 100]

def cdIsReservedLabel (key : List Nat) : Bool :=
  ConstellationCore.ByteSec.isPrefixOf cdReservedPrefixBytes key ||
  ConstellationCore.ByteSec.isPrefixOf cdCriPrefixBytes key

def cdFilterUntrustedImageLabels (keys : List (List Nat)) : List (List Nat) :=
  match keys with
  | [] => []
  | k :: rest =>
      if cdIsReservedLabel k then cdFilterUntrustedImageLabels rest
      else k :: cdFilterUntrustedImageLabels rest

/-! ## M1: Containerd Identifier Validation (`pkg/identifiers/validate.go`) -/

def cdIsIdentAlnum (b : Nat) : Bool :=
  (Nat.ble 48 b && Nat.ble b 57) ||
  (Nat.ble 65 b && Nat.ble b 90) ||
  (Nat.ble 97 b && Nat.ble b 122)

def cdIsIdentSep (b : Nat) : Bool :=
  Nat.beq b 46 || Nat.beq b 95 || Nat.beq b 45

def cdIsIdentAllowed (b : Nat) : Bool :=
  cdIsIdentAlnum b || cdIsIdentSep b

def cdEndsNonSep (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | b :: rest =>
      match rest with
      | [] => !cdIsIdentSep b
      | _ :: _ => cdEndsNonSep rest

def cdNoEdgeSep (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | b :: _ => (!cdIsIdentSep b) && cdEndsNonSep bs

def cdNoDoubleSep (prevSep : Bool) (bs : List Nat) : Bool :=
  match bs with
  | [] => true
  | b :: rest =>
      if cdIsIdentSep b then
        if prevSep then false else cdNoDoubleSep true rest
      else
        cdNoDoubleSep false rest

def cdIdentScan (prevSep : Bool) (bs : List Nat) : Bool :=
  match bs with
  | [] => !prevSep
  | b :: rest =>
      if cdIsIdentAlnum b then cdIdentScan false rest
      else if cdIsIdentSep b then
        if prevSep then false else cdIdentScan true rest
      else false

def cdIdentValidate (bs : List Nat) : Bool :=
  match bs with
  | [] => false
  | b :: rest =>
      Nat.ble (1 + rest.length) CD_MAX_IDENTIFIER_LEN &&
      cdIsIdentAlnum b &&
      cdIdentScan false rest

/-! ## M2: Label 4096-Byte Bound & Snapshot UID/GID Map Stripping (`pkg/labels/validate.go`, `core/unpack/unpacker.go`) -/

def cdLabelValidate (keyLen valLen : Nat) : Bool :=
  Nat.ble (keyLen + valLen) CD_MAX_LABEL_BYTES

inductive CdSnapLabelKind where
  | uidMapping
  | gidMapping
  | userAnnotation
  deriving Repr, DecidableEq

def cdIsSnapIdMapping (k : CdSnapLabelKind) : Bool :=
  match k with
  | .uidMapping => true
  | .gidMapping => true
  | .userAnnotation => false

def cdFilterSnapshotLabels (ks : List CdSnapLabelKind) : List CdSnapLabelKind :=
  match ks with
  | [] => []
  | k :: rest =>
      if cdIsSnapIdMapping k then cdFilterSnapshotLabels rest
      else k :: cdFilterSnapshotLabels rest

def cdHasSnapLabel (target : CdSnapLabelKind) (ks : List CdSnapLabelKind) : Bool :=
  match ks with
  | [] => false
  | k :: rest =>
      let eq := match target, k with
        | .uidMapping, .uidMapping => true
        | .gidMapping, .gidMapping => true
        | .userAnnotation, .userAnnotation => true
        | .uidMapping, .gidMapping => false
        | .uidMapping, .userAnnotation => false
        | .gidMapping, .uidMapping => false
        | .gidMapping, .userAnnotation => false
        | .userAnnotation, .uidMapping => false
        | .userAnnotation, .gidMapping => false
      if eq then true else cdHasSnapLabel target rest

/-! ## M3: Metadata GC Lease TTL Liveness (`core/metadata/gc.go`, `core/leases/lease.go`) -/

def cdGcLeaseKeep (st : ConstellationCore.Consensus.LeaseState) (now : Nat) : Bool :=
  ConstellationCore.Consensus.leaseActive st now

end ContainerdCodeCert.Spec
