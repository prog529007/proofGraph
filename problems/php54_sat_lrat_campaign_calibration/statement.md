# Exact PHP(5,4) SAT statement

Let `P = {0,1,2,3,4}` and `H = {0,1,2,3}`.  Variable
`x(p,h) = 4*p+h+1` says that pigeon `p` occupies hole `h`.  The exact
437-byte `instance.cnf` first forbids each pair of pigeons from sharing a hole,
then requires every pigeon to occupy at least one hole.

The root claim is the existence of a satisfying assignment for those exact
bytes.  The intended result is a refutation of that existence claim.  This is
a known finite calibration statement, not an open-problem result.
