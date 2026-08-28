#!/usr/bin/env python3
"""Image entry point for the authority-inert Linux verifier VM guest."""

from __future__ import annotations

from proofgraph.verifier_vm_protocol import guest_main


if __name__ == "__main__":
    raise SystemExit(guest_main())
