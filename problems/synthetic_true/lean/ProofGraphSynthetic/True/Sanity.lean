import ProofGraphSynthetic.True.CertificateFormat

namespace ProofGraphSynthetic.True

example : checkCertificate ⟨8⟩ = true := by decide
example : checkCertificate ⟨7⟩ = false := by decide
example : checkCertificate ⟨9⟩ = false := by decide

end ProofGraphSynthetic.True

