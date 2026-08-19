# Universal six-arm graceful-spider target

For sorted integers

```text
2 <= a1 <= a2 <= a3 <= a4 <= a5 <= a6,
```

let `S(a1,...,a6)` be the tree with one hub and exactly six arms, where arm
`i` is a path of `ai` edges from the hub.  Put `m = a1 + ... + a6`.

The unresolved target says that every such tree admits a bijection from its
`m + 1` vertices to `{0,...,m}` whose absolute differences on its `m` edges
are exactly `{1,...,m}`.

This means six total nontrivial arms, each of length at least two.  It does
not mean positive arm lengths starting at one, and it does not allow extra
pendant arms.
