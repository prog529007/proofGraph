import ProofGraphSpiders

/-!
# Hub-zero five-arm route for the six-arm campaign

This module fixes the exact restricted campaign statement corresponding to
Dumitru--Nacu, arXiv:2607.12597v2, Proposition 3.8.  The source proposition
quantifies over every five-arm spider.  The campaign root is narrower: all
arms are sorted and have at least two edges.  Removing its longest arm leaves
exactly the five-arm scope modeled below.

The existing `ProofGraphSpiders` package has a concrete six-arm certificate
semantics but no five-arm type and no proved safe-zone assembly theorem.  This
module therefore does not pretend that Proposition 3.8 has already been
formalized.  It freezes the missing construction as
`SafeZoneAssemblyObligation` and proves that this obligation, together with
the hub-zero five-arm premise, entails the existing six-arm root.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/--
The exact residual scope produced by deleting the longest arm of a campaign
six-arm spider.  It is deliberately narrower than the positive-arm scope of
the published Proposition 3.8.
-/
structure FiveArmSpider where
  l0 : Nat
  l1 : Nat
  l2 : Nat
  l3 : Nat
  l4 : Nat
  l0_nontrivial : 2 ≤ l0
  l1_nontrivial : 2 ≤ l1
  l2_nontrivial : 2 ≤ l2
  l3_nontrivial : 2 ≤ l3
  l4_nontrivial : 2 ≤ l4
  ordered01 : l0 ≤ l1
  ordered12 : l1 ≤ l2
  ordered23 : l2 ≤ l3
  ordered34 : l3 ≤ l4

def FiveArmSpider.armLengths (spider : FiveArmSpider) : List Nat :=
  [spider.l0, spider.l1, spider.l2, spider.l3, spider.l4]

def FiveArmSpider.edgeCount (spider : FiveArmSpider) : Nat :=
  spider.armLengths.sum

def FiveArmSpider.vertexCount (spider : FiveArmSpider) : Nat :=
  spider.edgeCount + 1

/-- Five residual arms in the same deterministic numeric vertex convention. -/
def FiveArmSpider.edges (spider : FiveArmSpider) : List (Nat × Nat) :=
  armEdges 1 spider.l0 ++
  armEdges (1 + spider.l0) spider.l1 ++
  armEdges (1 + spider.l0 + spider.l1) spider.l2 ++
  armEdges (1 + spider.l0 + spider.l1 + spider.l2) spider.l3 ++
  armEdges (1 + spider.l0 + spider.l1 + spider.l2 + spider.l3) spider.l4

def FiveArmSpider.edgeDifferences (spider : FiveArmSpider)
    (certificate : GracefulCertificate) : List Nat :=
  spider.edges.map (edgeDifference certificate.labels)

/--
Exact hub-pinned premise, not ordinary five-arm gracefulness.  The label list
uses hub-first, contiguous-arm, outward order.  It must contain exactly
`0,...,s`, the hub entry itself is `0`, and its edges realize `1,...,s`.
-/
def IsHubZeroGraceful (spider : FiveArmSpider)
    (certificate : GracefulCertificate) : Prop :=
  certificate.labels.head? = some 0 ∧
  ExactRange certificate.labels 0 spider.vertexCount ∧
  ExactRange (spider.edgeDifferences certificate) 1 spider.edgeCount

/-- The restricted auxiliary conjecture actually sufficient for this root. -/
def FiveArmHubZeroPremise : Prop :=
  ∀ spider : FiveArmSpider,
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful spider certificate

/-- Delete the sorted longest arm while preserving all campaign invariants. -/
def residualFive (spider : SixArmSpider) : FiveArmSpider where
  l0 := spider.l0
  l1 := spider.l1
  l2 := spider.l2
  l3 := spider.l3
  l4 := spider.l4
  l0_nontrivial := spider.l0_nontrivial
  l1_nontrivial := spider.l1_nontrivial
  l2_nontrivial := spider.l2_nontrivial
  l3_nontrivial := spider.l3_nontrivial
  l4_nontrivial := spider.l4_nontrivial
  ordered01 := spider.ordered01
  ordered12 := spider.ordered12
  ordered23 := spider.ordered23
  ordered34 := spider.ordered34

theorem residualFive_edgeCount_plus_longest (spider : SixArmSpider) :
    (residualFive spider).edgeCount + spider.l5 = spider.edgeCount := by
  change
    spider.l0 + (spider.l1 + (spider.l2 + (spider.l3 + spider.l4))) +
        spider.l5 =
      spider.l0 +
        (spider.l1 + (spider.l2 + (spider.l3 + (spider.l4 + spider.l5))))
  calc
    _ = spider.l0 +
        ((spider.l1 + (spider.l2 + (spider.l3 + spider.l4))) + spider.l5) :=
      Nat.add_assoc _ _ _
    _ = spider.l0 +
        (spider.l1 + ((spider.l2 + (spider.l3 + spider.l4)) + spider.l5)) :=
      congrArg (spider.l0 + ·) (Nat.add_assoc _ _ _)
    _ = spider.l0 +
        (spider.l1 + (spider.l2 + ((spider.l3 + spider.l4) + spider.l5))) :=
      congrArg (spider.l0 + ·)
        (congrArg (spider.l1 + ·) (Nat.add_assoc _ _ _))
    _ = spider.l0 +
        (spider.l1 + (spider.l2 + (spider.l3 + (spider.l4 + spider.l5)))) :=
      congrArg (spider.l0 + ·)
        (congrArg (spider.l1 + ·)
          (congrArg (spider.l2 + ·) (Nat.add_assoc _ _ _)))

/-- Existing concrete semantics for the restricted universal campaign root. -/
def UniversalSixArmGraceful : Prop :=
  ∀ spider : SixArmSpider,
    ∃ certificate : GracefulCertificate, IsGraceful spider certificate

/-- Which side of the unused interval contains the safe-zone hub. -/
inductive SafeZoneSide where
  | hubBelow
  | hubAbove
deriving DecidableEq, Repr

/-- Source-prescribed affine transport of a normalized residual label. -/
def transportResidualLabel (side : SafeZoneSide) (hub label : Nat) : Nat :=
  match side with
  | .hubBelow => hub + label
  | .hubAbove => hub - label

/--
Candidate data for Lemma 3.1's primary-arm construction.  These fields are
computational data only; they do not assert that the assembled certificate is
valid.  Keeping them explicit prevents an opaque implication from hiding the
mathematical construction that remains to be checked.
-/
structure SafeZoneCandidate (spider : SixArmSpider) where
  side : SafeZoneSide
  hubLabel : Nat
  primaryArmLabels : List Nat

/--
The only certificate that the frozen route permits a safe-zone candidate to
produce: transport the whole hub-zero residual labeling, then append the
longest-arm labels.  Because the residual hub is `0`, its transported first
entry is intended to be `hubLabel`.
-/
def assembleCandidate {spider : SixArmSpider}
    (safeZone : SafeZoneCandidate spider)
    (residual : GracefulCertificate) : GracefulCertificate where
  labels := residual.labels.map
      (transportResidualLabel safeZone.side safeZone.hubLabel) ++
    safeZone.primaryArmLabels

/--
Precise remaining formal obligation.  A proof must construct the safe-zone
data for every scoped six-arm spider and show that the source-prescribed
assembly maps *every* valid hub-zero residual witness to an existing
`ProofGraphSpiders.IsGraceful` certificate.  Thus it includes both Lemma 3.1's
zigzag arithmetic and the graph/list-index transport into the established
certificate semantics.
-/
def SafeZoneAssemblyObligation : Prop :=
  ∀ spider : SixArmSpider,
    ∃ safeZone : SafeZoneCandidate spider,
      ∀ residualCertificate : GracefulCertificate,
        IsHubZeroGraceful (residualFive spider) residualCertificate →
        IsGraceful spider
          (assembleCandidate safeZone residualCertificate)

/--
Kernel-checked dependency decomposition for the first universal route.

This is intentionally *not* named as a proof of Proposition 3.8: the
`SafeZoneAssemblyObligation` remains an explicit hypothesis.  Discharging
that hypothesis is exactly the next formal proof node.
-/
theorem universal_of_hubZeroFive_and_safeZoneAssembly
    (fiveArm : FiveArmHubZeroPremise)
    (safeZone : SafeZoneAssemblyObligation) :
    UniversalSixArmGraceful := by
  intro spider
  obtain ⟨residualCertificate, residualGraceful⟩ :=
    fiveArm (residualFive spider)
  obtain ⟨safeZoneCandidate, assembles⟩ := safeZone spider
  exact ⟨
    assembleCandidate safeZoneCandidate residualCertificate,
    assembles residualCertificate residualGraceful
  ⟩

/-- The route cannot silently manufacture the still-open five-arm premise. -/
theorem hubZeroFive_is_explicit_dependency
    (route : FiveArmHubZeroPremise → UniversalSixArmGraceful) :
    FiveArmHubZeroPremise → UniversalSixArmGraceful := route

end ProofGraphSpiderUniversal
