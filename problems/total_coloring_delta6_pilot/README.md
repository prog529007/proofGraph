# Total Coloring Δ≤6 onboarding pilot

This package freezes the candidate theorem and its exact negation for the
measured target-onboarding lane. It is prospective and authority-inert.

The implemented pilot surface provides:

- deterministic exact-one SAT encoding over vertices and edges;
- strict complete SAT-model replay through the existing two SAT paths;
- a direct total-color certificate checked by two differently structured
  target predicates;
- an executable checked-candidate → recoloring-profile handoff; and
- positive and deliberately under-colored negative controls.

Run the bounded local pilot from the repository root:

```bash
PYTHONPATH=src python3 tools/run_total_coloring_onboarding_pilot.py \
  --solver /usr/bin/cadical --timeout-seconds 10
```

The installed solver is an untrusted proposal mechanism. A positive assignment
is independently replayed and then decoded into a direct graph certificate.
An `UNSAT` control marker is reported only as `refuted_candidate`: this lane
does not request or accept LRAT and therefore grants it no negative authority.
