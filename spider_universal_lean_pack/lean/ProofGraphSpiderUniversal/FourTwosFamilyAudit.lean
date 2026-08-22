import ProofGraphSpiderUniversal.FourTwosFamily

/-!
# Standalone kernel surface for the selective four-twos handoff

This audit intentionally checks only the conditional bridge and the four
finite instances.  In particular, it does not advertise a closed quantified
family theorem.
-/

#check ProofGraphSpiderUniversal.fourTwosSpider
#check ProofGraphSpiderUniversal.fourTwosLongLabel
#check ProofGraphSpiderUniversal.fourTwosCertificate
#check ProofGraphSpiderUniversal.fourTwos_hubZero_of_permutations
#check ProofGraphSpiderUniversal.fourTwos_two_hubZero
#check ProofGraphSpiderUniversal.fourTwos_three_hubZero
#check ProofGraphSpiderUniversal.fourTwos_four_hubZero
#check ProofGraphSpiderUniversal.fourTwos_five_hubZero

#print axioms ProofGraphSpiderUniversal.fourTwos_hubZero_of_permutations
#print axioms ProofGraphSpiderUniversal.fourTwos_two_hubZero
#print axioms ProofGraphSpiderUniversal.fourTwos_three_hubZero
#print axioms ProofGraphSpiderUniversal.fourTwos_four_hubZero
#print axioms ProofGraphSpiderUniversal.fourTwos_five_hubZero
