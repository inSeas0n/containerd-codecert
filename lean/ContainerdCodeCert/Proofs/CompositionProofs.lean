import ContainerdCodeCert.Proofs.ImageRegistryProofs
import ContainerdCodeCert.Proofs.UnpackArchiveProofs
import ContainerdCodeCert.Proofs.OciIsolationProofs

namespace ContainerdCodeCert.Proofs

open ContainerdCodeCert.Spec
open ConstellationCore

/-! # End-to-End Composition: All 13 `containerd v2.4.4` OCI Pull, Unpack & Isolation Invariants -/

theorem master_containerd_v244_pull_and_isolation_safe
    (ws : CdWalkState) (hwalk : Protocol.Reachable cdWalkSys ws)
    (validDigest : Bool) (encLen : Nat) (h2 : cdReferrerLabelAdmit validDigest encLen = true)
    (expected offset avail : Nat) (h3 : cdContentCopyAdmit (.exact expected) offset avail = true)
    (sameOrigin : Bool) (hdrs : List CdHeaderName)
    (jsonBytes : Nat) (h5 : cdArchiveJsonAdmit jsonBytes = true)
    (us : CdUnpackState) (hunpack : Protocol.Reachable cdUnpackSys us)
    (os : CdOpaqueState) (hopaque : Protocol.Reachable cdOpaqueSys os)
    (uParsed : CdParsedInt) (h8 : cdWithUserAdmit uParsed = true)
    (isReg : Bool) (fileBytes : Nat) (h9 : cdUserFileAdmit isReg fileBytes = true)
    (lblKey : List Nat) (h10 : cdIsReservedLabel lblKey = false)
    (identBytes : List Nat) (hm1 : cdIdentValidate identBytes = true)
    (keyLen valLen : Nat) (hm2 : cdLabelValidate keyLen valLen = true)
    (snapKs : List CdSnapLabelKind)
    (lease : Consensus.LeaseState) (now : Nat)
    (hm3 : cdGcLeaseKeep lease now = true) :
    ws.refs ≤ CD_MAX_REFERENCES ∧
    ReferrerDigestSliceSafe validDigest encLen ∧
    ContentCopyBounded true offset expected avail ∧
    ExternalUrlCredsSafe sameOrigin
      (cdHasHeader .authorization (cdPrepareExternalHeaders sameOrigin hdrs))
      (cdHasHeader .proxyAuthorization (cdPrepareExternalHeaders sameOrigin hdrs))
      (cdHasHeader .cookie (cdPrepareExternalHeaders sameOrigin hdrs))
      (cdHasHeader .cookie2 (cdPrepareExternalHeaders sameOrigin hdrs)) ∧
    ArchiveJsonBounded jsonBytes ∧
    UnpackBoundedUnique us.refs us.unpacksForConfig ∧
    OpaqueWhiteoutOnce os.walksPerformed ∧
    (match uParsed with
      | .errRange => False
      | .validNeg => False
      | .validNonNeg n => UidGidNoOverflow true false n
      | .nonNumeric => UidGidNoOverflow false false 0) ∧
    UserFileReadSafe isReg fileBytes ∧
    NoReservedLabelSmuggled
      (ByteSec.isPrefixOf cdReservedPrefixBytes lblKey)
      (ByteSec.isPrefixOf cdCriPrefixBytes lblKey) ∧
    IdentifierSafe identBytes.length
      (CertComb.checkAll cdIsIdentAllowed identBytes)
      (cdNoEdgeSep identBytes)
      (cdNoDoubleSep false identBytes) ∧
    LabelAndSnapshotSafe keyLen valLen
      (cdHasSnapLabel .uidMapping (cdFilterSnapshotLabels snapKs))
      (cdHasSnapLabel .gidMapping (cdFilterSnapshotLabels snapKs)) ∧
    GcLeaseRetainedSafe lease now :=
  And.intro (h1_walkSys_all_reachable_bounded ws hwalk)
    (And.intro (h2_referrerLabelAdmit_sound validDigest encLen h2)
      (And.intro (h3_contentCopyAdmit_sound expected offset avail h3)
        (And.intro (h4_prepareExternalHeaders_sound sameOrigin hdrs)
          (And.intro (h5_archiveJsonAdmit_sound jsonBytes h5)
            (And.intro (h6_unpackSys_all_reachable_safe us hunpack)
              (And.intro (h7_opaqueSys_all_reachable_bounded os hopaque)
                (And.intro (h8_withUserAdmit_sound uParsed h8)
                  (And.intro (h9_userFileAdmit_sound isReg fileBytes h9)
                    (And.intro (h10_not_reserved_sound lblKey h10)
                      (And.intro (m1_identValidate_sound identBytes hm1)
                        (And.intro (m2_labelAndSnapshot_sound keyLen valLen snapKs hm2)
                          (m3_gcLeaseKeep_sound lease now hm3))))))))))))

end ContainerdCodeCert.Proofs
