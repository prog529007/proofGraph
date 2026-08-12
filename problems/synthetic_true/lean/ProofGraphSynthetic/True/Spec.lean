namespace ProofGraphSynthetic.True

/-- The locked synthetic target, restated for the offline build capsule. -/
def Target : Prop := ∃ n : Nat, n ≤ 8 ∧ n * n = 64

structure Certificate where
  value : Nat
deriving DecidableEq, Repr

abbrev CertificateSemantics (certificate : Certificate) : Prop :=
  certificate.value ≤ 8 ∧ certificate.value * certificate.value = 64

def checkCertificate (certificate : Certificate) : Bool :=
  decide (CertificateSemantics certificate)

theorem checkCertificate_sound
    (certificate : Certificate)
    (accepted : checkCertificate certificate = true) :
    CertificateSemantics certificate := by
  exact of_decide_eq_true accepted

theorem certificateSemantics_implies_target
    (certificate : Certificate)
    (valid : CertificateSemantics certificate) : Target := by
  exact ⟨certificate.value, valid⟩

def discoveredCertificate : Certificate := ⟨8⟩

theorem discoveredCertificate_checked :
    checkCertificate discoveredCertificate = true := by
  decide

theorem target : Target :=
  certificateSemantics_implies_target discoveredCertificate
    (checkCertificate_sound discoveredCertificate discoveredCertificate_checked)

end ProofGraphSynthetic.True
