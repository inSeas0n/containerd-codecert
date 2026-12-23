import Vendor.ConstellationCoreSingle

namespace ContainerdCodeCert.Spec

/-! # Tier-1 Human-Audited Security Specifications (`<= 5%` Owned TCB)

Independent mathematical security predicates for `containerd/containerd v2.4.4`
across OCI image/registry pull (`H1`–`H5`), unpack/archive isolation (`H6`–`H7`),
and OCI spec / label / identifier / lease governance (`H8`–`H10`, `M1`–`M3`).
None of these predicates call any Tier-2 implementation function.
-/

def CD_MAX_REFERENCES : Nat := 10000
def CD_REFERRER_DIGEST_LEN : Nat := 12
def CD_ARCHIVE_JSON_LIMIT : Nat := 20 * 1024 * 1024
def CD_MAX_USER_ID : Nat := 2147483647
def CD_MAX_USER_FILE_BYTES : Nat := 10 * 1024 * 1024
def CD_MAX_IDENTIFIER_LEN : Nat := 76
def CD_MAX_LABEL_BYTES : Nat := 4096

def GraphRefBounded (seen batch : Nat) : Prop :=
  seen + batch ≤ CD_MAX_REFERENCES

def ReferrerDigestSliceSafe (validDigest : Bool) (encodedLen : Nat) : Prop :=
  validDigest = true ∧ CD_REFERRER_DIGEST_LEN ≤ encodedLen

def ContentCopyBounded (sizeKnown : Bool) (offset expected copied : Nat) : Prop :=
  sizeKnown = false ∨ (offset ≤ expected ∧ copied = expected - offset)

def ExternalUrlCredsSafe (sameOrigin : Bool) (hasAuth hasProxyAuth hasCookie hasCookie2 : Bool) : Prop :=
  sameOrigin = true ∨
    (hasAuth = false ∧ hasProxyAuth = false ∧ hasCookie = false ∧ hasCookie2 = false)

def ArchiveJsonBounded (bytesRead : Nat) : Prop :=
  bytesRead ≤ CD_ARCHIVE_JSON_LIMIT

def UnpackBoundedUnique (totalRefs : Nat) (unpacksForConfig : Nat) : Prop :=
  totalRefs ≤ CD_MAX_REFERENCES ∧ unpacksForConfig ≤ 1

def OpaqueWhiteoutOnce (walksPerformed : Nat) : Prop :=
  walksPerformed ≤ 1

def UidGidNoOverflow (isNumeric parseOverflow : Bool) (idVal : Nat) : Prop :=
  parseOverflow = false ∧ (isNumeric = false ∨ idVal ≤ CD_MAX_USER_ID)

def UserFileReadSafe (isRegular : Bool) (bytesRead : Nat) : Prop :=
  isRegular = true ∧ bytesRead ≤ CD_MAX_USER_FILE_BYTES

def NoReservedLabelSmuggled (isContainerdPrefix isCriPrefix : Bool) : Prop :=
  isContainerdPrefix = false ∧ isCriPrefix = false

def IdentifierSafe (len : Nat) (allAllowed noEdgeSep noDoubleSep : Bool) : Prop :=
  1 ≤ len ∧ len ≤ CD_MAX_IDENTIFIER_LEN ∧
    allAllowed = true ∧ noEdgeSep = true ∧ noDoubleSep = true

def LabelAndSnapshotSafe (keyLen valLen : Nat) (hasUidMap hasGidMap : Bool) : Prop :=
  keyLen + valLen ≤ CD_MAX_LABEL_BYTES ∧ hasUidMap = false ∧ hasGidMap = false

def GcLeaseRetainedSafe (st : ConstellationCore.Consensus.LeaseState) (now : Nat) : Prop :=
  st.revoked = false ∧ now < st.grantTick + st.ttl

end ContainerdCodeCert.Spec
