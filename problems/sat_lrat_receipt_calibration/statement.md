# Exact PHP(5,4) unsatisfiability calibration

Let `P = {0,1,2,3,4}` and `H = {0,1,2,3}`. There is no injective function
`f : P -> H`.

For the executable SAT boundary, let variable `x(p,h) = 4*p+h+1` mean that
pigeon `p` occupies hole `h`. The exact canonical formula uses the clause and
byte ordering specified in `validation_semantics.md`. The formal target is that
this exact 20-variable, 45-clause formula is unsatisfiable.

This is a known finite calibration statement, not an open research claim.
