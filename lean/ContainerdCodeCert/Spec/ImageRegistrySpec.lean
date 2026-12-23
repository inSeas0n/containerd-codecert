import ContainerdCodeCert.Spec.SecuritySpec

namespace ContainerdCodeCert.Spec

/-! # Tier-2 Models: OCI Image, Referrers, Content Stream, Registry Fetch & Archive Import (`H1`–`H5`)

Direct Pure-`Init` models of:
- `H1` (`CVE-2026-53493`): `core/images/handlers.go` (`Walk` & `Dispatch` `MaxReferences = 10_000`)
- `H2` (`CVE-2026-95839`): `core/images/handlers.go` (`SetChildrenMappedLabels` digest slice guard)
- `H3` (`CVE-2026-154489`): `core/content/helpers.go` (`Copy` bounded `io.LimitReader(r, rem+1)`)
- `H4` (`CVE-2026-53490`): `core/remotes/docker/fetcher.go` (`equalASCIIFold`, `matchingRegistryHost`, `stripSensitiveHeadersForExternalURLs`)
- `H5` (`CVE-2023-25153`): `core/images/archive/importer.go` (`onUntarJSON` `jsonLimit = 20 MiB`)
-/

/-! ## H1: OCI Index Graph Traversal (`core/images/handlers.go`) -/

def cdWalkAdmit (seen batch : Nat) : Bool :=
  Nat.ble (seen + batch) CD_MAX_REFERENCES

structure CdWalkState where
  refs : Nat
  deriving Repr, DecidableEq

inductive CdWalkStep : CdWalkState → CdWalkState → Prop where
  | admitBatch (s : CdWalkState) (batch : Nat)
      (hadmit : cdWalkAdmit s.refs batch = true) :
      CdWalkStep s { refs := s.refs + batch }

def cdWalkSys : ConstellationCore.Protocol.TransSys CdWalkState where
  init s := s.refs = 0
  step := CdWalkStep

/-! ## H2: Referrer GC Label Digest Truncation (`core/images/handlers.go`) -/

def cdReferrerLabelAdmit (validDigest : Bool) (encodedLen : Nat) : Bool :=
  validDigest && ConstellationCore.ByteSec.sliceInBounds 0 CD_REFERRER_DIGEST_LEN encodedLen

/-! ## H3: Content Store Bounded Layer Copy (`core/content/helpers.go`) -/

inductive CdContentSize where
  | invalidNeg
  | unknown
  | exact (n : Nat)
  deriving Repr, DecidableEq

def cdContentCopyAdmit (sz : CdContentSize) (offset streamAvail : Nat) : Bool :=
  match sz with
  | .invalidNeg => false
  | .unknown => true
  | .exact expected =>
      ConstellationCore.ByteSec.sliceInBounds offset 0 expected &&
      Nat.beq streamAvail (expected - offset)

def cdContentCopyLimitedBytes (expected offset streamAvail : Nat) : Nat :=
  let rem := expected - offset
  let cap := rem + 1
  if Nat.ble streamAvail cap then streamAvail else cap

/-! ## H4: Docker Fetcher ASCII-Fold Origin Check & Header Strip (`core/remotes/docker/fetcher.go`) -/

def cdAsciiLowerByte (b : Nat) : Nat :=
  if Nat.ble 65 b && Nat.ble b 90 then b + 32 else b

def cdEqualAsciiByte (a b : Nat) : Bool :=
  Nat.beq (cdAsciiLowerByte a) (cdAsciiLowerByte b)

def cdEqualAsciiFold (xs ys : List Nat) : Bool :=
  ConstellationCore.CertComb.checkAllZip cdEqualAsciiByte xs ys

inductive CdScheme where
  | http
  | https
  | other
  deriving Repr, DecidableEq

def cdSchemeEq (a b : CdScheme) : Bool :=
  match a, b with
  | .http, .http => true
  | .https, .https => true
  | .other, .other => true
  | .http, .https => false
  | .http, .other => false
  | .https, .http => false
  | .https, .other => false
  | .other, .http => false
  | .other, .https => false

def cdEffectivePort (scheme : CdScheme) (explicitPort : Nat) : Nat :=
  if Nat.beq explicitPort 0 then
    match scheme with
    | .http => 80
    | .https => 443
    | .other => 0
  else
    explicitPort

def cdSameOrigin (uScheme hScheme : CdScheme) (uHost hHost : List Nat) (uPort hPort : Nat) : Bool :=
  cdSchemeEq uScheme hScheme &&
  cdEqualAsciiFold uHost hHost &&
  Nat.beq (cdEffectivePort uScheme uPort) (cdEffectivePort hScheme hPort)

inductive CdHeaderName where
  | authorization
  | proxyAuthorization
  | cookie
  | cookie2
  | accept
  | userAgent
  deriving Repr, DecidableEq

def cdIsSensitiveHeader (k : CdHeaderName) : Bool :=
  match k with
  | .authorization => true
  | .proxyAuthorization => true
  | .cookie => true
  | .cookie2 => true
  | .accept => false
  | .userAgent => false

def cdStripSensitiveHeaders (hdrs : List CdHeaderName) : List CdHeaderName :=
  match hdrs with
  | [] => []
  | k :: rest =>
      if cdIsSensitiveHeader k then cdStripSensitiveHeaders rest
      else k :: cdStripSensitiveHeaders rest

def cdHasHeader (target : CdHeaderName) (hdrs : List CdHeaderName) : Bool :=
  match hdrs with
  | [] => false
  | k :: rest =>
      let eq := match target, k with
        | .authorization, .authorization => true
        | .proxyAuthorization, .proxyAuthorization => true
        | .cookie, .cookie => true
        | .cookie2, .cookie2 => true
        | .accept, .accept => true
        | .userAgent, .userAgent => true
        | .authorization, .proxyAuthorization => false
        | .authorization, .cookie => false
        | .authorization, .cookie2 => false
        | .authorization, .accept => false
        | .authorization, .userAgent => false
        | .proxyAuthorization, .authorization => false
        | .proxyAuthorization, .cookie => false
        | .proxyAuthorization, .cookie2 => false
        | .proxyAuthorization, .accept => false
        | .proxyAuthorization, .userAgent => false
        | .cookie, .authorization => false
        | .cookie, .proxyAuthorization => false
        | .cookie, .cookie2 => false
        | .cookie, .accept => false
        | .cookie, .userAgent => false
        | .cookie2, .authorization => false
        | .cookie2, .proxyAuthorization => false
        | .cookie2, .cookie => false
        | .cookie2, .accept => false
        | .cookie2, .userAgent => false
        | .accept, .authorization => false
        | .accept, .proxyAuthorization => false
        | .accept, .cookie => false
        | .accept, .cookie2 => false
        | .accept, .userAgent => false
        | .userAgent, .authorization => false
        | .userAgent, .proxyAuthorization => false
        | .userAgent, .cookie => false
        | .userAgent, .cookie2 => false
        | .userAgent, .accept => false
      if eq then true else cdHasHeader target rest

def cdPrepareExternalHeaders (sameOrigin : Bool) (hdrs : List CdHeaderName) : List CdHeaderName :=
  if sameOrigin then hdrs else cdStripSensitiveHeaders hdrs

/-! ## H5: OCI Image Archive Importer JSON Bound (`core/images/archive/importer.go`) -/

def cdArchiveJsonAdmit (jsonBytes : Nat) : Bool :=
  ConstellationCore.MemLayout.mulFitsBound 1 jsonBytes CD_ARCHIVE_JSON_LIMIT

def cdArchiveJsonReadCap (jsonBytes : Nat) : Nat :=
  if Nat.ble jsonBytes CD_ARCHIVE_JSON_LIMIT then jsonBytes else CD_ARCHIVE_JSON_LIMIT

end ContainerdCodeCert.Spec
