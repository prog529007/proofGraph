# Specialist verification workflows

These workflows support the independent evidence and certification kernel.
They are not prerequisites for running ordinary adaptive discovery. Start with
[the architecture](../ARCHITECTURE.md) to distinguish research packet checking,
computational evidence and formal theorem acceptance.

- [Production verifier architecture](PRODUCTION_VERIFIER_ARCHITECTURE.md).
- [Cross-platform verification](CROSS_PLATFORM_VERIFICATION.md) and
  [executor migration](EXECUTOR_V2_MIGRATION.md).
- [V2 operator runbook](VERIFIER_V2_OPERATOR_RUNBOOK.md).
- Native Linux: [qualification operator](NATIVE_LINUX_V2_QUALIFICATION_OPERATOR.md)
  and [runtime-closure trace evidence](NATIVE_LINUX_V2_RUNTIME_CLOSURE_TRACE_EVIDENCE.md).
- Native Darwin: [qualification](NATIVE_DARWIN_V2_QUALIFICATION.md) and
  [generated GF2 positive canary](NATIVE_DARWIN_GF2_POSITIVE_CANARY.md).
- [Mac-hosted Linux verifier VM operator](MACOS_VM_V2_QUALIFICATION_OPERATOR.md).
  This optional verifier path is not the native macOS research backend.
- [Synthetic semantic-lock review](SEMANTIC_REVIEW.md).

Experimental qualification records are authority-inert unless the exact
deployment, policy and approval/state requirements are separately satisfied.
Passing portable tests or producing an editorial synthesis does not issue approval.
