# K5 lower-bound claim

There exists a red/blue coloring of `K5` with no monochromatic triangle.

The fixed executable witness is assignment code `220` under
`lex-edge-order-red-bit-lsb-first-v1`. Its red edges are

```text
(0,3), (0,4), (1,2), (1,4), (2,3)
```

and its blue edges are their complement in `K5`. Both color classes form a
five-cycle. The assignment certificate is bound to the exact canonical K5
DIMACS digest and must pass direct graph semantics, CNF evaluation, and an
independent implementation.

By restricting this coloring to the first `m` vertices, it also supplies a
triangle-avoiding coloring for every `m<5`. Therefore this one witness is
sufficient for the entire lower side of the conventional least-order claim.
