# Exact solver-derived graceful labeling of `S(2^6)`

Let `S(2,2,2,2,2,2)` be the tree with one hub and six arms of two edges each.
Use the deterministic representation in which the hub is vertex `0` and arm
vertices occupy the contiguous outward pairs `(1,2)`, `(3,4)`, `(5,6)`,
`(7,8)`, `(9,10)`, and `(11,12)`.

The exact vertex-index-ordered labeling

```text
(0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
```

is graceful: its vertex labels are exactly `0..12`, and the absolute label
differences on the twelve deterministic graph edges are exactly `1..12`.

This fixed finite statement is a positive framework calibration.  It neither
quantifies over other arm lengths nor asserts the universal six-arm graceful-
spider conjecture.
