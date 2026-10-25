"""Concrete one-turn child campaigns for Adaptive ProofGraph v1.

Every materialized adaptive node is executed as an ordinary, independently
journaled :class:`ResearchCampaignSpec`.  This module is the narrow bridge
between those two layers:

* :class:`AdaptiveCodexNodeCampaignFactory` builds one exact graph-context
  manifest, one static-checker Codex action, and one deterministic child slot;
* :class:`AdaptiveNodeCampaignAdapter` records the checked submission as
  authority-inert research observations and then stops after one turn; and
* :class:`AdaptivePacketOutcomeProjector` converts the checked packet's
  successor *intents* into coordinator-owned successor recipes.

The worker never creates DAG records.  In particular, local sibling IDs are
resolved here in declared order and the distributed adaptive coordinator
remains the only component which materializes proposals and nodes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from typing import Final

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore

from .adaptive import (
    ADAPTIVE_RETRY_PROPOSAL_PROFILE,
    AdaptiveJournal,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
    AdaptivePrerequisiteTerminal,
)
from .adaptive_codex import (
    ADAPTIVE_CODEX_ALLOWED_TOOL_IDS,
    ADAPTIVE_CODEX_CONFIG_OVERRIDES,
    ADAPTIVE_CODEX_FRONTIER_MODEL,
    ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
    ADAPTIVE_CODEX_PROFILE,
    ADAPTIVE_CODEX_RESTRICTED_PROFILE,
    adaptive_client_profile,
    adaptive_codex_allowed_tools,
    AdaptiveCodexToolchain,
    AdaptiveDeclaredToolchain,
    AdaptiveGraphContextManifest,
    AdaptiveGraphPayloadBinding,
    AdaptiveWorkspaceCheckpointManifest,
    adaptive_codex_network_policy,
    adaptive_codex_tool_policy,
)
from .model_client import CLAUDE_CLIENT, CODEX_CLIENT
from .adaptive_distributed import (
    AdaptiveCampaignOutcome,
    AdaptiveCampaignOutcomeProjector,
    AdaptiveProjectedSuccessor,
)
from .adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    AdaptiveBlocker,
    AdaptiveCitation,
    AdaptiveExecutionBinding,
    AdaptiveIntentBudgetHint,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveResearchPacketChecker,
    AdaptiveSuccessorIntent,
    AdaptiveSuccessorIntentKind,
    adaptive_research_packet_checker_identity,
)
from .adaptive_packet_emitter import source_bytes as adaptive_packet_emitter_source_bytes
from .adaptive_runtime import adaptive_semantic_dedup_key
from .campaign import ResearchCampaignResult
from .network_portability import NetworkCheckpointHandoff
from .codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from .distributed_campaign_fleet import DistributedCampaignSlot
from .discovery_memory import MAX_ARCHIVE_BYTES, MemoryBundle, memory_bundle, packet_record
from .journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchJournal,
)
from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from .worker_deadline import (
    CAMPAIGN_DEADLINE_PROFILE,
    SYNTHESIS_INPUT_PROFILE,
    deadline_instruction,
    validate_deadline_plan,
    validate_worker_deadline,
)


ADAPTIVE_NODE_ADAPTER_ID: Final[str] = "adaptive-node-v1"
ADAPTIVE_NODE_ACTION_KIND: Final[str] = "adaptive-research"
ADAPTIVE_NODE_STRATEGY_ID: Final[str] = "adaptive-codex-v1"
ADAPTIVE_NODE_CAMPAIGN_PROFILE: Final[str] = (
    "proofgraph.research.adaptive.node-campaign/1"
)
ADAPTIVE_PACKET_OUTCOME_PROJECTOR_PROFILE: Final[str] = (
    "proofgraph.research.adaptive.packet-outcome-projector/1"
)
ADAPTIVE_NODE_SPEC_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-node-spec+json;version=1"
)
ADAPTIVE_NODE_EXECUTION_PROFILE: Final[str] = (
    "proofgraph.research.adaptive.node-execution-profile/1"
)
ADAPTIVE_NODE_EXECUTION_PROFILE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-node-execution-profile+json;version=1"
)
ADAPTIVE_PACKET_CONTRACT_PROFILE: Final[str] = (
    "proofgraph.research.adaptive.packet-contract/1"
)
ADAPTIVE_PACKET_CONTRACT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-packet-contract+json;version=1"
)
ADAPTIVE_PACKET_EMITTER_MEDIA_TYPE: Final[str] = (
    "text/x-python; charset=utf-8; profile=proofgraph-adaptive-packet-emitter-v1"
)
ADAPTIVE_NODE_TERMINAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-node-terminal+json;version=1"
)
ADAPTIVE_EXECUTION_BINDING_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-execution-binding+json;version=1"
)
ADAPTIVE_SUCCESSOR_PROPOSAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-successor-proposal+json;version=1"
)
ADAPTIVE_GRAPH_CONTEXT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-graph-context+json;version=1"
)
ADAPTIVE_CHECKPOINT_MANIFEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.adaptive-workspace-checkpoint+json;version=1"
)
ADAPTIVE_CHECKPOINT_BLOB_MEDIA_TYPE: Final[str] = "application/octet-stream"


class AdaptiveNodeCampaignError(ValueError):
    """A concrete adaptive child campaign is ambiguous or cross-wired."""


@dataclass(frozen=True, slots=True)
class AdaptiveNodeExecutionProfile:
    """Exact semantics which turn an adaptive node into a live child run.

    This record is part of the child campaign's initial graph.  Consequently
    changing a worker/checker implementation, sandbox, model profile, or any
    declared research executable necessarily changes the campaign identity.
    Paths alone are insufficient: each tool binding also carries its bytes'
    digest and size through :class:`AdaptiveCodexToolchain`.
    """

    execution_implementation_identity_digest: str
    worker_identity_digest: str
    checker_implementation_identity_digest: str
    checker_identity_digest: str
    sandbox_policy_digest: str
    packet_contract_digest: str
    packet_emitter_digest: str
    toolchain: AdaptiveCodexToolchain
    research_network: str = "open"
    model_client: str = CODEX_CLIENT
    model: str = ADAPTIVE_CODEX_FRONTIER_MODEL
    model_effort: str | None = None

    def __post_init__(self) -> None:
        adaptive_codex_network_policy(self.research_network)
        adaptive_codex_allowed_tools(self.research_network, self.model_client)
        if type(self.model) is not str or not self.model:
            raise AdaptiveNodeCampaignError("adaptive execution profile model is invalid")
        if self.model_client == CLAUDE_CLIENT:
            if type(self.model_effort) is not str or not self.model_effort:
                raise AdaptiveNodeCampaignError("Claude execution profile requires an effort level")
        elif self.model_effort is not None:
            raise AdaptiveNodeCampaignError("Codex execution profile carries no separate effort")
        _digest(
            self.execution_implementation_identity_digest,
            "adaptive execution implementation identity",
        )
        _digest(self.worker_identity_digest, "adaptive worker identity")
        _digest(
            self.checker_implementation_identity_digest,
            "adaptive checker implementation identity",
        )
        _digest(self.checker_identity_digest, "adaptive checker identity")
        _digest(self.sandbox_policy_digest, "adaptive sandbox policy")
        _digest(self.packet_contract_digest, "adaptive packet contract")
        _digest(self.packet_emitter_digest, "adaptive packet emitter")
        if type(self.toolchain) not in (AdaptiveCodexToolchain, AdaptiveDeclaredToolchain):
            raise AdaptiveNodeCampaignError(
                "adaptive execution profile toolchain has wrong type"
            )
        self.toolchain.__post_init__()

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        claude = self.model_client == CLAUDE_CLIENT
        # Codex declarations keep their historical field set; the Claude
        # client adds its own fields so the two never share a digest.
        client_fields: dict[str, object] = (
            {
                "model_client": CLAUDE_CLIENT,
                "model_effort": self.model_effort,
            }
            if claude
            else {}
        )
        return {
            "action_kind": ADAPTIVE_NODE_ACTION_KIND,
            "adapter_id": ADAPTIVE_NODE_ADAPTER_ID,
            "allowed_tool_ids": list(adaptive_codex_allowed_tools(self.research_network, self.model_client)),
            "campaign_profile": ADAPTIVE_NODE_CAMPAIGN_PROFILE,
            "checker_capability": ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            "checker_identity_digest": self.checker_identity_digest,
            "checker_implementation_identity_digest": (
                self.checker_implementation_identity_digest
            ),
            "codex_config_overrides": [] if claude else [
                [key, value] for key, value in ADAPTIVE_CODEX_CONFIG_OVERRIDES
            ],
            "codex_profile": adaptive_client_profile(self.research_network, self.model_client),
            "execution_implementation_identity_digest": (
                self.execution_implementation_identity_digest
            ),
            "model": self.model,
            **client_fields,
            "network_policy": adaptive_codex_network_policy(self.research_network).to_dict(),
            "packet_contract_digest": self.packet_contract_digest,
            "packet_emitter_digest": self.packet_emitter_digest,
            "profile": ADAPTIVE_NODE_EXECUTION_PROFILE,
            "read_only_runtime_roots": [
                path.as_posix()
                for path in self.toolchain.read_only_runtime_roots
            ],
            "sandbox_policy_digest": self.sandbox_policy_digest,
            "schema_version": SCHEMA_VERSION,
            "strategy_id": ADAPTIVE_NODE_STRATEGY_ID,
            "tool_policy": adaptive_codex_tool_policy(
                self.sandbox_policy_digest, self.research_network, self.model_client
            ).to_dict(),
            "tools": self.toolchain.to_dicts(),
            "worker_identity_digest": self.worker_identity_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise AdaptiveNodeCampaignError(
            f"{label} is not a canonical digest"
        ) from exc


def _stored(
    store: ContentAddressedStore,
    payload: bytes,
    *,
    label: str,
) -> str:
    if type(payload) is not bytes:
        raise AdaptiveNodeCampaignError(f"{label} is not exact bytes")
    digest = sha256_digest(payload)
    observed = store.put(payload, expected_id=digest)
    if observed != digest:
        raise AdaptiveNodeCampaignError(
            f"content store changed the {label} digest"
        )
    return digest


def _canonical_record_bytes(record: object, *, label: str) -> bytes:
    to_dict = getattr(record, "to_dict", None)
    if not callable(to_dict):
        raise AdaptiveNodeCampaignError(f"{label} is not a canonical record")
    try:
        return canonical_json_bytes(to_dict())
    except (TypeError, ValueError, UnicodeError) as exc:
        raise AdaptiveNodeCampaignError(
            f"{label} cannot be canonically encoded"
        ) from exc


def _node_resource_budget(
    node_budget: AdaptiveNodeBudget,
    *,
    max_peak_memory_bytes: int = ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
    research_network: str = "open",
) -> ResearchResourceBudget:
    """Translate a graph allocation into the exact live Codex envelope."""

    if type(node_budget) is not AdaptiveNodeBudget:
        raise AdaptiveNodeCampaignError("adaptive node budget has wrong type")
    node_budget.__post_init__()
    adaptive_codex_network_policy(research_network)
    if research_network == "disabled" and node_budget.max_search_events != 0:
        raise AdaptiveNodeCampaignError("restricted research nodes require zero search budget")
    if node_budget.max_tool_calls < 1 or (research_network == "open" and node_budget.max_search_events < 1):
        raise AdaptiveNodeCampaignError(
            "full adaptive Codex nodes require positive tool and internet budgets"
        )
    if (
        type(max_peak_memory_bytes) is not int
        or not 64 * 1024 * 1024 <= max_peak_memory_bytes <= 1 << 40
    ):
        raise AdaptiveNodeCampaignError(
            "adaptive max_peak_memory_bytes is outside its hard bounds"
        )
    return ResearchResourceBudget(
        max_output_blobs=64,
        max_output_blob_bytes=min(1024 * 1024, node_budget.max_output_bytes),
        max_total_output_bytes=node_budget.max_output_bytes,
        max_wall_time_ms=node_budget.max_wall_time_ms,
        max_peak_memory_bytes=max_peak_memory_bytes,
        max_tool_calls=node_budget.max_tool_calls,
        max_network_requests=node_budget.max_search_events,
    )


def _packet_contract_draft_template() -> dict[str, object]:
    """Return one content-only draft covering every packet record/kind."""

    intents: list[dict[str, object]] = []
    for ordinal, kind in enumerate(AdaptiveSuccessorIntentKind):
        local_id = f"{kind.value}_lane"
        sibling_ids: list[str] = []
        if kind is AdaptiveSuccessorIntentKind.REPAIR:
            sibling_ids = ["critic_lane"]
        elif kind is AdaptiveSuccessorIntentKind.JOIN:
            sibling_ids = ["critic_lane", "repair_lane"]
        intents.append(
            {
                # Copying the template must not silently shorten all future
                # research. A focused allowance is an explicit model request.
                "budget_hint": None,
                "existing_dependency_node_digests": [],
                "expected_output": (
                    f"Return a rigorous checked {kind.value} research dossier."
                ),
                "kind": kind.value,
                "local_id": local_id,
                "local_sibling_dependency_ids": sibling_ids,
                "objective": f"Pursue the {kind.value} lane rigorously.",
                "priority_hint": max(0, 900 - ordinal),
                "rationale": (
                    f"The current state exposes a useful {kind.value} direction."
                ),
            }
        )
    return {
        "blockers": [
            {
                "code": "remaining_gap",
                "description": "A clearly identified research gap remains.",
                "related_input_digests": [],
            }
        ],
        "citations": [
            {
                "citation_id": "source_1",
                "locator": "Exact theorem, section, page, or result locator.",
                "retrieved_payload_digest": None,
                "title": "Replace with the exact cited source title",
                "url": "https://example.com/source",
            }
        ],
        "progress_claims": [
            {
                "basis": "Give the concrete derivation, computation, or source basis.",
                "citation_ids": ["source_1"],
                "claim_id": "concrete_progress",
                "related_input_digests": [],
                "statement": "State one precise authority-inert research conclusion.",
            }
        ],
        "status": AdaptivePacketStatus.PROGRESS.value,
        "successor_intents": intents,
        "summary": "Replace with a concise account of concrete progress and remaining gaps.",
    }


def adaptive_packet_contract_payload() -> bytes:
    """Canonical human/machine packet contract supplied to every node."""

    draft_template = _packet_contract_draft_template()
    nested_fields = {
        "blocker": {
            "fields": sorted(AdaptiveBlocker._FIELDS),
            "types": {
                "code": "token string [a-z][a-z0-9_]{0,63}",
                "description": "nonempty trimmed UTF-8 string, at most 32768 bytes",
                "related_input_digests": (
                    "sorted duplicate-free array of target/context sha256 digests"
                ),
            },
        },
        "budget_hint": {
            "fields": sorted(AdaptiveIntentBudgetHint._FIELDS),
            "types": {
                "max_output_bytes": "integer 1..268435456",
                "max_search_events": "integer 0..100000",
                "max_tool_calls": "integer 0..100000",
                "max_wall_time_ms": "integer 1..604800000",
            },
        },
        "citation": {
            "fields": sorted(AdaptiveCitation._FIELDS),
            "types": {
                "citation_id": "token string [a-z][a-z0-9_]{0,63}",
                "locator": "nonempty trimmed UTF-8 string, at most 32768 bytes",
                "retrieved_payload_digest": "null or canonical sha256 digest",
                "title": "nonempty trimmed UTF-8 string, at most 32768 bytes",
                "url": "unauthenticated absolute http(s) URL, at most 8192 bytes",
            },
        },
        "progress_claim": {
            "fields": sorted(AdaptiveProgressClaim._FIELDS),
            "types": {
                "basis": "nonempty trimmed UTF-8 string, at most 32768 bytes",
                "citation_ids": (
                    "sorted duplicate-free array of citation_id tokens declared in this draft"
                ),
                "claim_id": "token string [a-z][a-z0-9_]{0,63}",
                "related_input_digests": (
                    "sorted duplicate-free array of target/context sha256 digests"
                ),
                "statement": "nonempty trimmed UTF-8 string, at most 32768 bytes",
            },
        },
        "successor_intent": {
            "fields": sorted(AdaptiveSuccessorIntent._FIELDS),
            "types": {
                "budget_hint": "null or exact budget_hint object; coordinator may ignore/clamp",
                "existing_dependency_node_digests": (
                    "sorted duplicate-free array allowed by AdaptiveExecutionBinding"
                ),
                "expected_output": "nonempty trimmed UTF-8 string, at most 32768 bytes",
                "kind": "one value from intent_kinds",
                "local_id": "packet-local token string [a-z][a-z0-9_]{0,63}",
                "local_sibling_dependency_ids": (
                    "sorted duplicate-free prior local_id array; backward references only"
                ),
                "objective": "nonempty trimmed UTF-8 string, at most 65536 bytes",
                "priority_hint": "integer 0..1000; non-authoritative scheduling hint",
                "rationale": "nonempty trimmed UTF-8 string, at most 65536 bytes",
            },
        },
    }
    payload = {
        "authority": False,
        "authority_effect": "none",
        "auto_bound_fields": {
            "authoritative_status_created": "constant false",
            "authority": "constant false",
            "authority_effect": "constant 'none'",
            "child_campaign_digest": "the unique AdaptiveExecutionBinding context",
            "closure_created": "constant false",
            "context_input_digests": "control/envelope.json context_digests",
            "exploration_digest": "the unique AdaptiveExecutionBinding context",
            "node_digest": "the unique AdaptiveExecutionBinding context",
            "node_envelope_digest": "verified sha256 of control/envelope.json",
            "profile": "constant 'proofgraph.research.adaptive.packet/1'",
            "schema_version": "constant integer 1",
            "target_input_digest": "control/envelope.json target_digest",
            "workspace_checkpoint_output_digest": (
                "constant null; the runner-owned checkpoint boundary may patch it later"
            ),
        },
        "draft_fields": sorted(
            {
                "blockers",
                "citations",
                "progress_claims",
                "status",
                "successor_intents",
                "summary",
            }
        ),
        "draft_template": draft_template,
        "emitter": {
            "draft_default": "work/adaptive-packet-draft.json",
            "instructions": [
                (
                    "Parse the AdaptiveGraphContextManifest context, select its context "
                    "binding whose semantic_role is packet_emitter, and map that binding's "
                    "payload_digest to a path in control/request.json contexts."
                ),
                (
                    "Save a content-only JSON object with exactly draft_fields; the "
                    "draft_template is structurally complete and may be copied and edited."
                ),
                (
                    "Run: python3 <packet_emitter_context_path> --workspace . "
                    "--draft work/adaptive-packet-draft.json "
                    "--output outputs/adaptive-packet.json"
                ),
                (
                    "The emitter validates immutable request/envelope/context bindings, "
                    "writes canonical packet bytes, and prints the exact generic output "
                    "manifest entry. It also preflights ALL files under outputs/ against "
                    "execution_metadata.output_limits (per-file, aggregate and entry caps). "
                    "Run it again AFTER every output edit, immediately before submitting; "
                    "fix errors by splitting/summarizing deliverables or using enabled "
                    "large-evidence transport. Add --complete-manifest to print the ENTIRE "
                    "final response JSON with exact hashes/bindings and auxiliary outputs. "
                    "Return that JSON unchanged; do not reimplement the manifest machinery."
                ),
            ],
            "output_default": "outputs/adaptive-packet.json",
            "semantic_role": "packet_emitter",
            "stdlib_only": True,
        },
        "intent_kinds": [item.value for item in AdaptiveSuccessorIntentKind],
        "nested_fields": nested_fields,
        "packet_template": {
            "authoritative_status_created": False,
            "authority": False,
            "authority_effect": "none",
            "blockers": draft_template["blockers"],
            "child_campaign_digest": (
                "<auto:AdaptiveExecutionBinding.child_campaign_digest>"
            ),
            "citations": draft_template["citations"],
            "closure_created": False,
            "context_input_digests": (
                "<auto:control/envelope.json.context_digests>"
            ),
            "exploration_digest": (
                "<auto:AdaptiveExecutionBinding.exploration_digest>"
            ),
            "node_digest": "<auto:AdaptiveExecutionBinding.node_digest>",
            "node_envelope_digest": "<auto:sha256(control/envelope.json)>",
            "profile": "proofgraph.research.adaptive.packet/1",
            "progress_claims": draft_template["progress_claims"],
            "schema_version": SCHEMA_VERSION,
            "status": draft_template["status"],
            "successor_intents": draft_template["successor_intents"],
            "summary": draft_template["summary"],
            "target_input_digest": (
                "<auto:control/envelope.json.target_digest>"
            ),
            "workspace_checkpoint_output_digest": None,
        },
        "packet_template_notice": (
            "This shows the complete emitted shape. Never copy <auto:...> "
            "placeholders into an output; the packet_emitter replaces them from "
            "immutable inputs. Edit and submit only draft_template fields."
        ),
        "packet_fields": sorted(AdaptiveResearchPacket._FIELDS),
        "packet_media_type": ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
        "packet_profile": "proofgraph.research.adaptive.packet/1",
        "profile": ADAPTIVE_PACKET_CONTRACT_PROFILE,
        "rules": [
            "The packet is an authority-inert research report and never a proof claim.",
            "All record IDs/codes are duplicate-free within their arrays.",
            "A repair with sibling references must include an earlier critic.",
            "A join needs at least two existing and/or prior-sibling dependencies.",
            "blocked, exhausted, and inconclusive require at least one blocker.",
            "candidate and counterexample require at least one progress claim.",
            "progress requires at least one progress claim or successor intent.",
            "At most 128 claims, 128 blockers, 256 citations, and 64 intents are allowed.",
        ],
        "schema_version": SCHEMA_VERSION,
        "statuses": [item.value for item in AdaptivePacketStatus],
    }
    return canonical_json_bytes(payload)


def _instruction(
    node: AdaptiveNodeSpec,
    research_network: str = "open",
    *,
    allow_successors: bool = True,
    research_mode: str = "adaptive",
    model_client: str = CODEX_CLIENT,
) -> str:
    """Return the graph-native, full-agent output contract for one node.

    The envelope digest is deliberately not interpolated here: doing so would
    create a self-referential hash.  The worker can hash the immutable
    ``control/envelope.json`` which the boundary materializes.
    """

    single_stream = research_mode == "single-stream"
    unfinished_work = (
        "this is one session of a persistent single research stream. Preserve "
        "your state for its automatic serial continuation; do not delegate. "
        if single_stream else
        "substantial unfinished work belongs in focused successor nodes. "
        if allow_successors else
        "this is a direct single-node run and no successor can execute. "
        "Solve, revise, and verify internally rather than delegating. "
    )
    successor_instructions = (
        "This is the non-branching single-stream baseline. Set successor_intents "
        "to an empty list. The launcher schedules exactly one serial continuation "
        "after a checked packet while the original campaign deadline permits, "
        "including after an honest blocked or exhausted report. The next session "
        "receives your bounded work/ checkpoint and declared outputs, not an "
        "unbounded conversation or disposable tmp/ state. Keep cumulative notes "
        "and sources sufficient to resume the investigation. No other researcher "
        "or adaptive decomposition is available.\n\n"
        if single_stream else
        "Successor intents are requests only; the coordinator decides whether "
        "to create them. Useful kinds are critic, repair, continuation, "
        "alternative, counterexample, formalization, join, deepen, verify, "
        "assumption_analysis, literature, generalize, and synthesize. Each "
        "intent has local_id, kind, objective, expected_output, rationale, "
        "priority_hint, budget_hint, existing_dependency_node_digests, and "
        "local_sibling_dependency_ids. Sibling references must point backward "
        "to earlier intents in this same packet; joins require at least two "
        "dependencies and a repair using sibling references must include an "
        "earlier critic. Only name existing dependency nodes allowed by the "
        "execution binding.\n\n"
        if allow_successors else
        "This run has no available successor nodes. Set successor_intents to "
        "an empty list, even though the shared packet contract documents "
        "successor kinds and contains example intents. Persist on the exact "
        "root task yourself; investigate alternatives and verify candidates "
        "within this allowance. Report unresolved blockers honestly if no "
        "solution is found.\n\n"
    )
    if research_network != "open":
        network_text = "only supplied research context (no web or network), "
    elif model_client == CLAUDE_CLIENT:
        network_text = "network research through sandboxed shell commands, "
    else:
        network_text = "live internet research, "
    client_name = "Claude Code" if model_client == CLAUDE_CLIENT else "Codex/ChatGPT"
    return (
        "proofgraph.adaptive-node-prompt/1\n"
        f"Node kind: {node.kind.value}\n"
        f"Objective: {node.objective}\n"
        f"Expected result: {node.expected_output}\n\n"
        f"Hard node allowance: {node.requested_budget.max_wall_time_ms} ms, "
        f"{node.requested_budget.max_tool_calls} tool calls, "
        f"{node.requested_budget.max_search_events} search events. "
        "Record your start time and budget the investigation. Finish the packet "
        "and final manifest before the allowance expires; "
        f"{unfinished_work}Long actions reserve twenty "
        "percent, capped at fifteen minutes, for a single handoff finalization "
        "within this same allowance if research runs out of time.\n\n"
        f"You are a full mathematical research agent {'in one persistent, non-branching research stream' if single_stream else 'at one node of an adaptive exploration DAG'}. "
        f"Use deep reasoning, {network_text}shell, "
        "Python, Lean, CaDiCaL, and standard `cc`/`c++` compilation whenever "
        "useful. Compiled programs and their results are authority-inert "
        "research aids, not proof claims. Make substantive progress "
        "on this exact objective; inspect every relevant digest-bound parent, "
        "dependency, result, citation, and checkpoint supplied in inputs/. "
        "The work/ tree is causal handoff, not bulk scratch: keep it to at most "
        "48 regular files, 256 directories, 512 KiB per file, and 2 MiB total. "
        "Put downloads, extracted tools, generated corpora, caches, and other "
        "large or disposable computation under tmp/ instead; copy only concise "
        "proof notes, source, and state needed by a child into work/. Put every "
        "durable deliverable under outputs/. If work/ exceeds its bounds the "
        "runner discards only the checkpoint and still checks the research "
        "packet and declared outputs. At startup, inspect existing work/, tmp/, "
        "and outputs/ before beginning: they may contain a restored parent "
        "checkpoint or partial work from a same-node transient retry. Keep a "
        "concise work/progress.md updated after substantive advances so that a "
        "same-node retry can continue without reconstructing the investigation. "
        "After the first useful finding or concrete next-step plan, create the "
        "content-only packet draft and update it alongside progress.md; run the "
        "emitter early to catch contract mistakes. Do not postpone all reporting "
        "until a complete proof is found. Record unfinished calculations and "
        f"{'specific continuation objectives' if allow_successors else 'remaining obstacles'}, "
        "with their uncertainty explicit. "
        "Do not attempt to invoke another "
        f"{client_name} process.\n\n"
        "The target is the exact root problem statement. One context is the "
        "AdaptiveGraphContextManifest and exactly one is the "
        "AdaptiveExecutionBinding. Read control/request.json to map every "
        "digest to a file. In the graph manifest, locate the context binding "
        "with semantic_role 'packet_contract' and the one with semantic_role "
        "'packet_emitter'; map both payload_digest values through the request "
        "context records. The canonical contract contains every exact nested "
        "field, type, status, successor kind, rule, and a complete content-only "
        "draft template. Read it before writing the packet.\n\n"
        "Prefer the supplied stdlib-only emitter: save a draft with exactly "
        "blockers, citations, progress_claims, status, successor_intents, and "
        "summary under work/, then run `python3 <packet_emitter_context_path> "
        "--workspace . --draft work/adaptive-packet-draft.json --output "
        "outputs/adaptive-packet.json`. It validates the draft, verifies the "
        "immutable request/envelope/inputs, and auto-binds all exploration, "
        "node, child-campaign, envelope, target, context, schema, profile, and "
        "authority-inert fields. It prints the exact generic output-manifest "
        "entry for the packet and preflights ALL auxiliary output sizes/counts "
        "using execution_metadata.output_limits. Run it again AFTER your last "
        "output edit, immediately before submitting. Fix every reported error: "
        "split/summarize oversized reports, or use enabled large-evidence "
        "transport outside outputs/. Add --complete-manifest to print the ENTIRE "
        "final JSON (including auxiliary outputs); return it directly and do not "
        "reimplement metadata hashing or packet plumbing. Do not override or guess those fields. Declare "
        "exactly one AdaptiveResearchPacket output with media type "
        f"{ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE!r}. The packet is a research "
        "report, never a proof claim.\n\n"
        f"{successor_instructions}"
        "Set workspace_checkpoint_output_digest to null; the runner-owned "
        "checkpoint boundary may attach a bounded checkpoint after execution. "
        "Auxiliary reports, code, formalizations, and computation logs are "
        "welcome as separately declared outputs. Every exact separately "
        "declared output from a prerequisite with a checked packet is supplied "
        "to its successors with semantic_role 'prerequisite_auxiliary_output'. "
        "These "
        "bytes are authority-inert research material and are not independently "
        "checker-accepted merely because the prerequisite packet was checked. "
        "Assess the relevant hypotheses and evidence before relying on them; "
        "reserve separate review jobs for consequential claims or changed proofs. Serialize the packet with "
        "sorted keys and compact JSON separators. Follow the generic final "
        "output-manifest contract supplied by the worker boundary."
    )


@dataclass(frozen=True, slots=True)
class AdaptiveNodeCampaignMaterial:
    """Exact local material reconstructed for one activated adaptive node."""

    slot: DistributedCampaignSlot
    action: ProposedResearchAction
    context_manifest: AdaptiveGraphContextManifest
    execution_binding: AdaptiveExecutionBinding
    execution_profile: AdaptiveNodeExecutionProfile

    def __post_init__(self) -> None:
        if type(self.slot) is not DistributedCampaignSlot:
            raise AdaptiveNodeCampaignError("adaptive material slot has wrong type")
        if type(self.action) is not ProposedResearchAction:
            raise AdaptiveNodeCampaignError("adaptive material action has wrong type")
        if type(self.context_manifest) is not AdaptiveGraphContextManifest:
            raise AdaptiveNodeCampaignError(
                "adaptive material context manifest has wrong type"
            )
        if type(self.execution_binding) is not AdaptiveExecutionBinding:
            raise AdaptiveNodeCampaignError(
                "adaptive material execution binding has wrong type"
            )
        if type(self.execution_profile) is not AdaptiveNodeExecutionProfile:
            raise AdaptiveNodeCampaignError(
                "adaptive material execution profile has wrong type"
            )
        self.slot.__post_init__()
        self.action.__post_init__()
        self.context_manifest.__post_init__()
        self.execution_binding.__post_init__()
        self.execution_profile.__post_init__()
        if (
            self.slot.campaign_digest
            != self.execution_binding.child_campaign_digest
            or self.action.envelope.target_digest
            != self.context_manifest.target.payload_digest
        ):
            raise AdaptiveNodeCampaignError(
                "adaptive node material components differ"
            )


class AdaptiveNodeCampaignAdapter:
    """Propose one exact action, retain its outputs, and terminate."""

    interface_version = "research.domain-adapter/1"
    adapter_id = ADAPTIVE_NODE_ADAPTER_ID

    def __init__(self, action: ProposedResearchAction) -> None:
        if type(action) is not ProposedResearchAction:
            raise AdaptiveNodeCampaignError("adaptive adapter action has wrong type")
        action.__post_init__()
        if action.binding.adapter_id != self.adapter_id:
            raise AdaptiveNodeCampaignError("adaptive adapter action route changed")
        self.action = action
        self.coordinator_derivation_identity_digest = sha256_digest(
            canonical_json_bytes(
                {
                    "action_digest": action.binding.action_digest,
                    "adapter_id": self.adapter_id,
                    "profile": ADAPTIVE_NODE_CAMPAIGN_PROFILE,
                    "schema_version": SCHEMA_VERSION,
                }
            )
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        if type(state) is not ResearchStateView:
            raise AdaptiveNodeCampaignError("adaptive adapter state has wrong type")
        if not isinstance(resolved_observations, Mapping):
            raise AdaptiveNodeCampaignError(
                "adaptive adapter observations are not a mapping"
            )
        if state.completed_steps:
            return ()
        if self.action.envelope.frontier_digest != state.frontier_digest:
            raise AdaptiveNodeCampaignError(
                "adaptive action was built for another child frontier"
            )
        return (self.action,)

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if type(state) is not ResearchStateView:
            raise AdaptiveNodeCampaignError("adaptive delta state has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            raise AdaptiveNodeCampaignError("adaptive attempt has wrong type")
        attempt.__post_init__()
        if attempt.action != self.action:
            raise AdaptiveNodeCampaignError("adaptive adapter received another action")
        required = {
            self.action.envelope.target_digest,
            *self.action.envelope.context_digests,
        }
        if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
            raise AdaptiveNodeCampaignError("adaptive action inputs changed")
        output_digests = (
            ()
            if attempt.submission is None
            else tuple(
                sorted(
                    {
                        item.payload_digest
                        for item in attempt.submission.outputs
                    }
                )
            )
        )
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=output_digests,
        ).with_digest()
        return DerivedResearchDelta(delta)


class AdaptiveCodexNodeCampaignFactory:
    """Deterministically materialize full-Codex child campaign slots."""

    interface_version = "proofgraph.research.adaptive-node-campaign-factory/1"

    def __init__(
        self,
        *,
        adaptive_journal: AdaptiveJournal,
        research_journal: ResearchJournal,
        toolchain: AdaptiveCodexToolchain,
        worker_identity_digest: str,
        checker_implementation_identity_digest: str,
        sandbox_policy_digest: str,
        execution_implementation_identity_digest: str,
        max_peak_memory_bytes: int = ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
        research_network: str = "open",
        research_mode: str = "adaptive",
        deadline_plan: dict[str, int] | None = None,
        model_client: str = CODEX_CLIENT,
        model: str = ADAPTIVE_CODEX_FRONTIER_MODEL,
        model_effort: str | None = None,
        discovery_memory: bool = False,
        memory_archive_bytes: int = MAX_ARCHIVE_BYTES,
    ) -> None:
        if type(adaptive_journal) is not AdaptiveJournal:
            raise AdaptiveNodeCampaignError("factory requires an adaptive journal")
        if type(research_journal) is not ResearchJournal:
            raise AdaptiveNodeCampaignError("factory requires a research journal")
        if adaptive_journal.ledger is not research_journal.ledger:
            raise AdaptiveNodeCampaignError("factory journals do not share a ledger")
        if type(toolchain) not in (AdaptiveCodexToolchain, AdaptiveDeclaredToolchain):
            raise AdaptiveNodeCampaignError("factory toolchain has wrong type")
        toolchain.__post_init__()
        if not isinstance(research_journal.store, ContentAddressedStore):
            raise AdaptiveNodeCampaignError("factory store has wrong interface")
        self.adaptive_journal = adaptive_journal
        self.research_journal = research_journal
        self.store = research_journal.store
        self.toolchain = toolchain
        self.worker_identity_digest = _digest(
            worker_identity_digest,
            "adaptive worker identity",
        )
        self.checker_implementation_identity_digest = _digest(
            checker_implementation_identity_digest,
            "adaptive checker implementation identity",
        )
        self.sandbox_policy_digest = _digest(
            sandbox_policy_digest,
            "adaptive sandbox policy",
        )
        self.execution_implementation_identity_digest = _digest(
            execution_implementation_identity_digest,
            "adaptive execution implementation identity",
        )
        if (
            type(max_peak_memory_bytes) is not int
            or not 64 * 1024 * 1024 <= max_peak_memory_bytes <= 1 << 40
        ):
            raise AdaptiveNodeCampaignError(
                "adaptive max_peak_memory_bytes is outside its hard bounds"
            )
        adaptive_codex_network_policy(research_network)
        self.research_network = research_network
        if research_mode not in {"adaptive", "single-stream"}:
            raise AdaptiveNodeCampaignError("unsupported research mode")
        self.research_mode = research_mode
        self.deadline_plan = (
            None if deadline_plan is None else validate_deadline_plan(deadline_plan)
        )
        self.model_client = model_client
        self.model = model
        self.model_effort = model_effort
        self.max_peak_memory_bytes = max_peak_memory_bytes
        self.discovery_memory = discovery_memory
        self.memory_archive_bytes = memory_archive_bytes
        self.checker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=self.worker_identity_digest,
            discovery_store=self.store,
            implementation_identity_digest=(
                self.checker_implementation_identity_digest
            ),
        )
        self.checker_identity_digest = (
            adaptive_research_packet_checker_identity(
                implementation_identity_digest=(
                    self.checker_implementation_identity_digest
                ),
                expected_worker_identity_digest=self.worker_identity_digest,
            )
        )
        if self.checker.checker_identity_digest != self.checker_identity_digest:
            raise AdaptiveNodeCampaignError("static checker identity changed")
        self.packet_contract_payload = adaptive_packet_contract_payload()
        self.packet_emitter_payload = adaptive_packet_emitter_source_bytes()
        self.packet_contract_digest = sha256_digest(self.packet_contract_payload)
        self.packet_emitter_digest = sha256_digest(self.packet_emitter_payload)
        self.execution_profile = AdaptiveNodeExecutionProfile(
            execution_implementation_identity_digest=(
                self.execution_implementation_identity_digest
            ),
            worker_identity_digest=self.worker_identity_digest,
            checker_implementation_identity_digest=(
                self.checker_implementation_identity_digest
            ),
            checker_identity_digest=self.checker_identity_digest,
            sandbox_policy_digest=self.sandbox_policy_digest,
            packet_contract_digest=self.packet_contract_digest,
            packet_emitter_digest=self.packet_emitter_digest,
            toolchain=self.toolchain,
            research_network=self.research_network,
            model_client=self.model_client,
            model=self.model,
            model_effort=self.model_effort,
        )

    def materialize(
        self,
        node: AdaptiveNodeSpec,
        prerequisites: tuple[AdaptivePrerequisiteTerminal, ...],
    ) -> DistributedCampaignSlot:
        return self.materialize_with_context(node, prerequisites).slot

    def materialize_with_context(
        self,
        node: AdaptiveNodeSpec,
        prerequisites: tuple[AdaptivePrerequisiteTerminal, ...],
        *,
        handoff: NetworkCheckpointHandoff | None = None,
    ) -> AdaptiveNodeCampaignMaterial:
        if handoff is not None:
            if type(handoff) is not NetworkCheckpointHandoff:
                raise AdaptiveNodeCampaignError("node checkpoint handoff has wrong type")
            handoff.__post_init__()
        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveNodeCampaignError("factory node has wrong type")
        node.require_valid_digest()
        if (
            node.checker_capability
            != ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY
            or node.checker_identity_digest != self.checker_identity_digest
        ):
            raise AdaptiveNodeCampaignError(
                "adaptive node does not pin the static packet checker route"
            )
        if type(prerequisites) is not tuple or any(
            type(item) is not AdaptivePrerequisiteTerminal
            for item in prerequisites
        ):
            raise AdaptiveNodeCampaignError(
                "factory prerequisites have wrong types"
            )
        for item in prerequisites:
            item.__post_init__()

        state = self.adaptive_journal.resume(node.exploration_digest)
        if node.node_digest not in {
            item.node_digest for item in state.materialized_nodes
        }:
            raise AdaptiveNodeCampaignError("factory node is not materialized")
        expected_prerequisites = tuple(
            sorted({*node.parent_node_digests, *node.dependency_node_digests})
        )
        if tuple(item.node_digest for item in prerequisites) != expected_prerequisites:
            raise AdaptiveNodeCampaignError(
                "factory prerequisite inventory differs from the node"
            )
        terminal_by_node = {
            item.node_digest: item for item in state.node_terminals
        }
        for prerequisite in prerequisites:
            terminal = terminal_by_node.get(prerequisite.node_digest)
            if terminal is None or (
                terminal.campaign_digest != prerequisite.campaign_digest
                or terminal.campaign_terminal_digest
                != prerequisite.campaign_terminal_digest
            ):
                raise AdaptiveNodeCampaignError(
                    "factory prerequisite terminal binding changed"
                )

        node_payload = _canonical_record_bytes(node, label="adaptive node")
        node_payload_digest = _stored(
            self.store,
            node_payload,
            label="adaptive node",
        )
        execution_profile_payload = self.execution_profile.to_bytes()
        execution_profile_payload_digest = _stored(
            self.store,
            execution_profile_payload,
            label="adaptive node execution profile",
        )
        packet_contract_payload_digest = _stored(
            self.store,
            self.packet_contract_payload,
            label="adaptive packet contract",
        )
        packet_emitter_payload_digest = _stored(
            self.store,
            self.packet_emitter_payload,
            label="adaptive packet emitter",
        )
        deadline_descriptor = self._deadline_descriptor(state.spec.root_question_digest)
        deadline_digest = (
            None if deadline_descriptor is None else _stored(
                self.store, canonical_json_bytes(deadline_descriptor),
                label="adaptive campaign deadline",
            )
        )
        memory = memory_bundle(state, node, self.research_journal,
                               max_archive_bytes=self.memory_archive_bytes) if self.discovery_memory else None
        memory_digest = None if memory is None else _stored(self.store, memory.index, label="campaign memory")
        initial = ResearchInitialGraph(
            root_question_digest=state.spec.root_question_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=tuple(
                sorted(
                    (
                        node_payload_digest,
                        execution_profile_payload_digest,
                        packet_contract_payload_digest,
                        packet_emitter_payload_digest,
                        *((deadline_digest,) if deadline_digest is not None else ()),
                        *((handoff.digest,) if handoff is not None else ()),
                        *((memory_digest,) if memory_digest is not None else ()),
                    )
                )
            ),
        ).with_digest()
        campaign = ResearchCampaignSpec(
            root_question_digest=state.spec.root_question_digest,
            initial_state_digest=initial.initial_state_digest,
            initial_frontier_digest=initial.initial_state_digest,
            adapter_id=ADAPTIVE_NODE_ADAPTER_ID,
            limits=ResearchCampaignLimits(
                max_steps=1,
                max_failures=1,
                max_wall_time_ms=node.requested_budget.max_wall_time_ms,
                max_total_output_bytes=node.requested_budget.max_output_bytes,
            ),
        ).with_digest()
        execution_binding = AdaptiveExecutionBinding(
            exploration_digest=node.exploration_digest,
            node_digest=node.node_digest,
            child_campaign_digest=campaign.campaign_digest,
            allowed_dependency_node_digests=tuple(sorted({*expected_prerequisites, *(() if memory is None else memory.nodes)})),
        )
        manifest, payloads = self._context(
            state=state,
            node=node,
            node_payload=node_payload,
            execution_profile_payload=execution_profile_payload,
            packet_contract_payload=self.packet_contract_payload,
            packet_emitter_payload=self.packet_emitter_payload,
            execution_binding=execution_binding,
            terminal_by_node=terminal_by_node,
            handoff=handoff,
            memory=memory,
        )
        target_digest, context_digests, resolved = manifest.worker_inputs(payloads)
        for digest, payload in resolved.items():
            if _stored(self.store, payload, label="adaptive action input") != digest:
                raise AdaptiveNodeCampaignError(
                    "adaptive action input identity changed"
                )

        wrapup_node = deadline_descriptor is not None and deadline_descriptor["role"] != "research"
        instruction = _instruction(
            node,
            self.research_network,
            allow_successors=(
                not wrapup_node
                and self.research_mode != "single-stream"
                and state.spec.budget.max_nodes != 1
                and state.spec.budget.max_depth != 0
            ),
            research_mode="adaptive" if wrapup_node else self.research_mode,
            model_client=self.model_client,
        )
        if deadline_descriptor is not None:
            instruction += deadline_instruction(deadline_descriptor)
        if memory is not None and not wrapup_node:
            from .discovery_prompt import DISCOVERY_INSTRUCTION, EARLY_BRANCHING_INSTRUCTION
            instruction += DISCOVERY_INSTRUCTION
            if (node.kind is AdaptiveNodeKind.ROOT and self.research_mode == "adaptive"
                    and state.spec.budget.max_concurrent_nodes > 1
                    and state.spec.budget.max_nodes != 1 and state.spec.budget.max_depth != 0):
                instruction += EARLY_BRANCHING_INSTRUCTION
        if wrapup_node:
            instruction += (
                "\nCAMPAIGN WRAP-UP OVERRIDE: This is a reserved synthesis action, "
                "not a new investigation or serial research continuation. Consolidate "
                "the supplied findings into a readable, structured account with precise "
                "claims, assumptions, evidence references, verification status, conflicts, "
                "unfinished work, and limitations. Keep conjectures and interrupted drafts "
                "distinct from established results. Do not claim novelty without evidence. "
                "Set successor_intents to an empty list. Submit the packet and durable "
                "report before your execution cutoff; no continuation is promised.\n"
            )
        envelope = ResearchNodeEnvelope(
            node_id=f"adaptive-{node.kind.value}-{node.node_digest[7:23]}",
            frontier_digest=initial.initial_state_digest,
            target_digest=target_digest,
            context_digests=context_digests,
            instruction=instruction,
            budget=_node_resource_budget(
                node.requested_budget,
                max_peak_memory_bytes=self.max_peak_memory_bytes,
                research_network=self.research_network,
            ),
            tool_policy=adaptive_codex_tool_policy(self.sandbox_policy_digest, self.research_network, self.model_client),
            network_policy=adaptive_codex_network_policy(self.research_network),
        )
        action = ProposedResearchAction(
            ResearchActionBinding(
                node_envelope_digest=envelope.payload_digest,
                adapter_id=ADAPTIVE_NODE_ADAPTER_ID,
                action_kind=ADAPTIVE_NODE_ACTION_KIND,
                strategy_id=ADAPTIVE_NODE_STRATEGY_ID,
                worker_identity_digest=self.worker_identity_digest,
                checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
                checker_identity_digest=self.checker_identity_digest,
            ).with_digest(),
            envelope,
        )
        adapter = AdaptiveNodeCampaignAdapter(action)
        self.research_journal.persist_initial_graph(initial)
        self.research_journal.append_campaign(campaign)
        material = AdaptiveNodeCampaignMaterial(
            slot=DistributedCampaignSlot(
                spec=campaign,
                initial_graph=initial,
                adapter=adapter,
            ),
            action=action,
            context_manifest=manifest,
            execution_binding=execution_binding,
            execution_profile=self.execution_profile,
        )
        return material

    def _deadline_descriptor(self, question_digest: str) -> dict[str, object] | None:
        if self.deadline_plan is None:
            return None
        role = "research"
        cutoff = self.deadline_plan["handoff_cutoff_unix_ms"]
        question = self.store.get(question_digest)
        if sha256_digest(question) != question_digest:
            raise AdaptiveNodeCampaignError("root question bytes changed")
        try:
            value = json.loads(question)
        except (ValueError, UnicodeError, RecursionError):
            value = None
        if type(value) is dict and value.get("profile") == SYNTHESIS_INPUT_PROFILE:
            role = value.get("role")
            cutoff = value.get("execution_cutoff_unix_ms")
            if role not in ("accumulator", "synthesis"):
                raise AdaptiveNodeCampaignError("synthesis input has invalid deadline role")
        return validate_worker_deadline({
            **self.deadline_plan,
            "profile": CAMPAIGN_DEADLINE_PROFILE,
            "role": role,
            "execution_cutoff_unix_ms": cutoff,
        })

    def _context(
        self,
        *,
        state,  # AdaptiveReplayState, kept unimported to avoid a wide surface.
        node: AdaptiveNodeSpec,
        node_payload: bytes,
        execution_profile_payload: bytes,
        packet_contract_payload: bytes,
        packet_emitter_payload: bytes,
        execution_binding: AdaptiveExecutionBinding,
        terminal_by_node: Mapping[str, AdaptiveNodeTerminal],
        handoff: NetworkCheckpointHandoff | None,
        memory: MemoryBundle | None = None,
    ) -> tuple[AdaptiveGraphContextManifest, dict[str, bytes]]:
        try:
            target_payload = self.store.get(state.spec.root_question_digest)
        except Exception as exc:
            raise AdaptiveNodeCampaignError(
                "root question bytes are absent from the content store"
            ) from exc
        if sha256_digest(target_payload) != state.spec.root_question_digest:
            raise AdaptiveNodeCampaignError("root question bytes changed")
        target = AdaptiveGraphPayloadBinding.capture(
            semantic_role="root_problem",
            relation="target",
            media_type="text/plain; charset=utf-8",
            payload=target_payload,
        )
        payloads: dict[str, bytes] = {
            target.payload_digest: target_payload,
        }
        contexts: list[AdaptiveGraphPayloadBinding] = []

        def add(
            *,
            semantic_role: str,
            relation: str,
            media_type: str,
            payload: bytes,
            source_node_digest: str | None = None,
            result_digest: str | None = None,
        ) -> None:
            binding = AdaptiveGraphPayloadBinding.capture(
                semantic_role=semantic_role,
                relation=relation,
                media_type=media_type,
                payload=payload,
                source_node_digest=source_node_digest,
                result_digest=result_digest,
            )
            existing = payloads.get(binding.payload_digest)
            if existing is not None:
                if existing != payload:
                    raise AdaptiveNodeCampaignError("adaptive context digest collision")
                return
            payloads[binding.payload_digest] = payload
            contexts.append(binding)

        add(
            semantic_role="node_spec",
            relation="source",
            media_type=ADAPTIVE_NODE_SPEC_MEDIA_TYPE,
            payload=node_payload,
            source_node_digest=node.node_digest,
        )
        add(
            semantic_role="execution_profile",
            relation="reference",
            media_type=ADAPTIVE_NODE_EXECUTION_PROFILE_MEDIA_TYPE,
            payload=execution_profile_payload,
            source_node_digest=node.node_digest,
        )
        add(
            semantic_role="packet_contract",
            relation="reference",
            media_type=ADAPTIVE_PACKET_CONTRACT_MEDIA_TYPE,
            payload=packet_contract_payload,
            source_node_digest=node.node_digest,
        )
        add(
            semantic_role="packet_emitter",
            relation="reference",
            media_type=ADAPTIVE_PACKET_EMITTER_MEDIA_TYPE,
            payload=packet_emitter_payload,
            source_node_digest=node.node_digest,
        )
        binding_payload = execution_binding.to_bytes()
        add(
            semantic_role="execution_binding",
            relation="reference",
            media_type=ADAPTIVE_EXECUTION_BINDING_MEDIA_TYPE,
            payload=binding_payload,
            source_node_digest=node.node_digest,
        )
        if memory is not None:
            for role, media, payload in (
                ("campaign_memory", "application/json", memory.index),
                ("campaign_memory_archive", "application/zip", memory.archive),
                ("campaign_memory_tool", "text/x-python", memory.helper),
            ):
                add(semantic_role=role, relation="reference", media_type=media, payload=payload)

        from .deadline_synthesis import consolidation_reading_brief
        brief = consolidation_reading_brief(target_payload)
        if brief is not None:
            add(semantic_role="consolidation_brief", relation="reference",
                media_type="text/markdown", payload=brief)
            from .proof_package import reporting_inputs
            for role, media, payload in reporting_inputs(json.loads(target_payload), self.store):
                add(semantic_role=role, relation="reference", media_type=media, payload=payload)

        proposal = next(
            (
                item
                for item in state.proposals
                if item.proposed_node_digest == node.node_digest
            ),
            None,
        )
        if node.root_node_digest is None:
            if proposal is not None:
                raise AdaptiveNodeCampaignError("adaptive root unexpectedly has a proposal")
        elif proposal is None:
            raise AdaptiveNodeCampaignError("adaptive child has no source proposal")
        if proposal is not None:
            add(
                semantic_role="source_proposal",
                relation="source",
                media_type=ADAPTIVE_SUCCESSOR_PROPOSAL_MEDIA_TYPE,
                payload=_canonical_record_bytes(
                    proposal,
                    label="adaptive source proposal",
                ),
                source_node_digest=proposal.proposer_node_digest,
            )

        # Give the direct source checkpoint first claim on any duplicate
        # payload digest.  An auxiliary output is allowed to have identical
        # bytes, but that must not erase the checkpoint role used for restore.
        source = None if proposal is None else next(
            item for item in state.materialized_nodes
            if item.node_digest == proposal.proposer_node_digest
        )
        if handoff is not None:
            if source is None:
                raise AdaptiveNodeCampaignError("root cannot carry a source checkpoint handoff")
            add(semantic_role="execution_handoff", relation="reference", media_type="application/json",
                payload=handoff.record, source_node_digest=source.node_digest)
            checkpoint_digest = None
            if handoff.checkpoint is not None:
                checkpoint = handoff.checkpoint
                source_id = checkpoint.manifest.source_node_digest
                if source_id not in terminal_by_node or source_id not in {
                    *node.parent_node_digests, *node.dependency_node_digests,
                }:
                    raise AdaptiveNodeCampaignError("handoff checkpoint source is not a terminal prerequisite")
                checkpoint_digest = checkpoint.manifest.payload_digest
                add(semantic_role="workspace_checkpoint", relation="checkpoint",
                    media_type=ADAPTIVE_CHECKPOINT_MANIFEST_MEDIA_TYPE,
                    payload=checkpoint.manifest.to_bytes(), source_node_digest=source_id)
                for blob in checkpoint.blobs:
                    add(semantic_role="checkpoint_blob", relation="checkpoint", media_type=ADAPTIVE_CHECKPOINT_BLOB_MEDIA_TYPE,
                        payload=blob.payload, source_node_digest=source_id)
            if handoff.certificate is not None:
                add(semantic_role="portability_certificate", relation="reference", media_type="application/json",
                    payload=handoff.certificate, source_node_digest=source.node_digest)
                add(semantic_role="portability_contract", relation="reference", media_type="application/json",
                    payload=canonical_json_bytes(handoff.contract.to_dict()), source_node_digest=source.node_digest)
        elif source is not None and source.checker_identity_digest != node.checker_identity_digest:
            # A different execution route has no checkpoint compatibility claim.
            # Keep research outputs as inputs, but never restore the source work/.
            checkpoint_digest = None
            add(
                semantic_role="execution_handoff",
                relation="reference",
                media_type="application/vnd.proofgraph.adaptive-execution-handoff+json;version=1",
                payload=canonical_json_bytes({
                    "profile": "proofgraph.research.adaptive-execution-handoff/1",
                    "workspace_mode": "fresh",
                    "source_node_digest": source.node_digest,
                    "source_checker_identity_digest": source.checker_identity_digest,
                    "target_checker_identity_digest": node.checker_identity_digest,
                    "target_worker_identity_digest": self.worker_identity_digest,
                    "checkpoint_restored": False,
                }),
                source_node_digest=source.node_digest,
            )
        else:
            checkpoint_digest = self._checkpoint_context(
                proposal=proposal,
                terminal_by_node=terminal_by_node,
                add=add,
                state=state,
            )

        result_digests: list[str] = []
        prerequisite_sources = []
        source_nodes = {item.node_digest: item for item in state.materialized_nodes}
        for prerequisite_node in sorted(
            {*node.parent_node_digests, *node.dependency_node_digests}
        ):
            terminal = terminal_by_node[prerequisite_node]
            result_digests.append(terminal.terminal_digest)
            if terminal.checked_packet_digest is None:
                result_payload = _canonical_record_bytes(
                    terminal,
                    label="adaptive prerequisite terminal",
                )
                role = "prerequisite_terminal"
                media_type = ADAPTIVE_NODE_TERMINAL_MEDIA_TYPE
            else:
                result_payload = self.store.get(terminal.checked_packet_digest)
                if sha256_digest(result_payload) != terminal.checked_packet_digest:
                    raise AdaptiveNodeCampaignError(
                        "checked prerequisite packet bytes changed"
                    )
                role = "checked_parent_packet"
                media_type = ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE
            add(
                semantic_role=role,
                relation="result",
                media_type=media_type,
                payload=result_payload,
                source_node_digest=prerequisite_node,
                result_digest=terminal.terminal_digest,
            )
            auxiliary = self._prerequisite_auxiliary_outputs(terminal)
            for output in auxiliary:
                add(
                    semantic_role="prerequisite_auxiliary_output",
                    relation="result",
                    media_type=output.media_type,
                    payload=output.payload,
                    source_node_digest=prerequisite_node,
                    result_digest=terminal.terminal_digest,
                )
            if memory is not None and terminal.checked_packet_digest is not None:
                record = packet_record(source_nodes[prerequisite_node], terminal, self.research_journal)
                transferred = {output.payload_digest for output in auxiliary}
                prerequisite_sources.append({"node_digest": prerequisite_node,
                    "artifacts": [{"digest": artifact["digest"], "path": artifact.get("path")}
                                  for artifact in record["artifacts"] if artifact["digest"] in transferred]})

        if prerequisite_sources:
            add(semantic_role="prerequisite_evidence_index", relation="reference", media_type="application/json",
                payload=canonical_json_bytes({"profile": "proofgraph.discovery-prerequisite-evidence/1",
                    "exploration_digest": node.exploration_digest, "node_digest": node.node_digest,
                    "nodes": prerequisite_sources}))

        manifest = AdaptiveGraphContextManifest(
            node_digest=node.node_digest,
            source_proposal_digest=(
                None if proposal is None else proposal.proposal_digest
            ),
            lineage_node_digests=node.parent_node_digests,
            dependency_node_digests=node.dependency_node_digests,
            result_digests=tuple(sorted(result_digests)),
            target=target,
            contexts=tuple(sorted(contexts, key=lambda item: item.sort_key)),
            tools=self.toolchain.tools,
            checkpoint_manifest_digest=checkpoint_digest,
        )
        return manifest, payloads

    def _prerequisite_auxiliary_outputs(
        self,
        terminal: AdaptiveNodeTerminal,
    ) -> tuple[ResearchOutputBlob, ...]:
        """Recover exact, non-authoritative declared outputs for one prerequisite."""

        if terminal.checked_packet_digest is None:
            return ()
        child = self.research_journal.resume(terminal.campaign_digest)
        campaign_terminal = child.campaign_terminal
        if campaign_terminal is None or (
            campaign_terminal.campaign_terminal_digest
            != terminal.campaign_terminal_digest
            or campaign_terminal.head_step_terminal_digest
            != terminal.final_step_terminal_digest
            or len(child.step_terminals) != 1
        ):
            raise AdaptiveNodeCampaignError(
                "prerequisite child campaign terminal differs from adaptive terminal"
            )
        step = child.step_terminals[0]
        attempt = self.research_journal.load_checked_attempt(
            action_digest=step.action_digest,
            submission_digest=step.submission_digest,
            telemetry_digest=step.telemetry_digest,
            check_result_digest=step.check_result_digest,
        )
        submission = attempt.submission
        check = attempt.check_result
        if submission is None or check is None or (
            terminal.checked_packet_digest
            not in check.checked_output_digests
        ):
            raise AdaptiveNodeCampaignError(
                "prerequisite checked packet has no exact checked submission"
            )
        observed_digests = tuple(
            sorted({item.payload_digest for item in submission.outputs})
        )
        if observed_digests != terminal.output_digests:
            raise AdaptiveNodeCampaignError(
                "prerequisite declared outputs differ from adaptive terminal"
            )
        internal_media_types = {
            ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
            ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        }
        return tuple(
            output
            for output in submission.outputs
            if output.media_type not in internal_media_types
        )

    def _checkpoint_context(
        self,
        *,
        proposal,
        terminal_by_node: Mapping[str, AdaptiveNodeTerminal],
        add,
        state,
    ) -> str | None:
        if proposal is None:
            return None
        source_terminal = terminal_by_node[proposal.proposer_node_digest]
        packet_digest = source_terminal.checked_packet_digest
        checkpoint_source = proposal.proposer_node_digest
        if packet_digest is None and proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE:
            # An explicit renewal may restore the failed session's *checked*
            # direct source, never the failed session's unsubmitted workspace.
            previous = next((p for p in state.proposals
                             if p.proposed_node_digest == checkpoint_source), None)
            if previous is not None and previous.proposer_node_digest in terminal_by_node:
                nodes = {n.node_digest: n for n in state.materialized_nodes}
                candidate = previous.proposer_node_digest
                if nodes[candidate].checker_identity_digest == nodes[checkpoint_source].checker_identity_digest:
                    checkpoint_source = candidate
                    source_terminal = terminal_by_node[candidate]
                    packet_digest = source_terminal.checked_packet_digest
        if packet_digest is None:
            return None
        packet = AdaptiveResearchPacket.from_bytes(self.store.get(packet_digest))
        manifest_digest = packet.workspace_checkpoint_output_digest
        if manifest_digest is None:
            return None
        manifest_payload = self.store.get(manifest_digest)
        manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(manifest_payload)
        if manifest.source_node_digest != checkpoint_source:
            raise AdaptiveNodeCampaignError(
                "continuation checkpoint belongs to another source node"
            )
        add(
            semantic_role="workspace_checkpoint",
            relation="checkpoint",
            media_type=ADAPTIVE_CHECKPOINT_MANIFEST_MEDIA_TYPE,
            payload=manifest_payload,
            source_node_digest=checkpoint_source,
        )
        for item in manifest.files:
            blob_payload = self.store.get(item.payload_digest)
            if len(blob_payload) != item.size_bytes:
                raise AdaptiveNodeCampaignError(
                    "continuation checkpoint blob size changed"
                )
            add(
                semantic_role="checkpoint_blob",
                relation="checkpoint",
                media_type=ADAPTIVE_CHECKPOINT_BLOB_MEDIA_TYPE,
                payload=blob_payload,
                source_node_digest=checkpoint_source,
            )
        return manifest_digest


_INTENT_KIND_TO_NODE_KIND: Final[dict[AdaptiveSuccessorIntentKind, AdaptiveNodeKind]] = {
    AdaptiveSuccessorIntentKind.CRITIC: AdaptiveNodeKind.VERIFY,
    AdaptiveSuccessorIntentKind.REPAIR: AdaptiveNodeKind.REPAIR,
    AdaptiveSuccessorIntentKind.CONTINUATION: AdaptiveNodeKind.CONTINUE_RESEARCH,
    AdaptiveSuccessorIntentKind.ALTERNATIVE: AdaptiveNodeKind.ALTERNATIVE,
    AdaptiveSuccessorIntentKind.COUNTEREXAMPLE: AdaptiveNodeKind.COUNTEREXAMPLE,
    AdaptiveSuccessorIntentKind.FORMALIZATION: AdaptiveNodeKind.FORMALIZE,
    AdaptiveSuccessorIntentKind.JOIN: AdaptiveNodeKind.JOIN,
    AdaptiveSuccessorIntentKind.DEEPEN: AdaptiveNodeKind.DEEPEN,
    AdaptiveSuccessorIntentKind.VERIFY: AdaptiveNodeKind.VERIFY,
    AdaptiveSuccessorIntentKind.ASSUMPTION_ANALYSIS: (
        AdaptiveNodeKind.ASSUMPTION_ANALYSIS
    ),
    AdaptiveSuccessorIntentKind.LITERATURE: AdaptiveNodeKind.LITERATURE,
    AdaptiveSuccessorIntentKind.GENERALIZE: AdaptiveNodeKind.GENERALIZE,
    AdaptiveSuccessorIntentKind.SYNTHESIZE: AdaptiveNodeKind.SYNTHESIZE,
}


class AdaptivePacketOutcomeProjector:
    """Project checked packets into deterministic coordinator recipes."""

    interface_version = "proofgraph.research.adaptive-packet-projector/1"

    def __init__(
        self,
        *,
        adaptive_journal: AdaptiveJournal,
        research_journal: ResearchJournal,
        checker_identity_digest: str,
        successor_budget: AdaptiveNodeBudget,
        convergence: bool = False,
    ) -> None:
        if type(adaptive_journal) is not AdaptiveJournal:
            raise AdaptiveNodeCampaignError("projector requires adaptive journal")
        if type(research_journal) is not ResearchJournal:
            raise AdaptiveNodeCampaignError("projector requires research journal")
        if adaptive_journal.ledger is not research_journal.ledger:
            raise AdaptiveNodeCampaignError("projector journals differ")
        if type(successor_budget) is not AdaptiveNodeBudget:
            raise AdaptiveNodeCampaignError("projector successor budget has wrong type")
        successor_budget.__post_init__()
        self.adaptive_journal = adaptive_journal
        self.research_journal = research_journal
        self.checker_identity_digest = _digest(
            checker_identity_digest,
            "projector checker identity",
        )
        self.successor_budget = successor_budget
        self.convergence = convergence
        self.identity_digest = sha256_digest(
            canonical_json_bytes(
                {
                    "checker_capability": (
                        ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY
                    ),
                    "checker_identity_digest": self.checker_identity_digest,
                    "intent_kind_mapping": {
                        key.value: value.value
                        for key, value in sorted(
                            _INTENT_KIND_TO_NODE_KIND.items(),
                            key=lambda item: item[0].value,
                        )
                    },
                    "profile": ADAPTIVE_PACKET_OUTCOME_PROJECTOR_PROFILE,
                    "schema_version": SCHEMA_VERSION,
                    "successor_budget": successor_budget.to_dict(),
                    **({"convergence": "versioned-memory/1"} if convergence else {}),
                }
            )
        )
        if not isinstance(self, AdaptiveCampaignOutcomeProjector):
            raise AdaptiveNodeCampaignError("projector protocol changed")

    def project(
        self,
        node: AdaptiveNodeSpec,
        result: ResearchCampaignResult,
    ) -> AdaptiveCampaignOutcome:
        if type(node) is not AdaptiveNodeSpec:
            raise AdaptiveNodeCampaignError("projected node has wrong type")
        if type(result) is not ResearchCampaignResult:
            raise AdaptiveNodeCampaignError("projected result has wrong type")
        if result.spec.adapter_id != ADAPTIVE_NODE_ADAPTER_ID:
            raise AdaptiveNodeCampaignError("projected campaign uses another adapter")
        if len(result.journal_state.step_terminals) != 1:
            return self._failed(node, result)
        step = result.journal_state.step_terminals[0]
        attempt = self.research_journal.load_checked_attempt(
            action_digest=step.action_digest,
            submission_digest=step.submission_digest,
            telemetry_digest=step.telemetry_digest,
            check_result_digest=step.check_result_digest,
        )
        if attempt.submission is None or attempt.check_result is None:
            return self._failed(node, result)
        packet_outputs = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE
        )
        if len(packet_outputs) != 1:
            return self._failed(node, result)
        packet_output = packet_outputs[0]
        if packet_output.payload_digest not in set(
            attempt.check_result.checked_output_digests
        ):
            return self._failed(node, result)
        try:
            packet = AdaptiveResearchPacket.from_bytes(packet_output.payload)
        except Exception:
            return self._failed(node, result)
        if (
            packet.node_digest != node.node_digest
            or packet.exploration_digest != node.exploration_digest
            or packet.child_campaign_digest != result.spec.campaign_digest
        ):
            raise AdaptiveNodeCampaignError(
                "checked packet differs from projected node/campaign"
            )

        disposition = self._disposition(packet, attempt.check_result.verdict)
        successors = (
            self._successors(node, packet)
            if disposition is not AdaptiveNodeTerminalDisposition.FAILED
            else ()
        )
        return AdaptiveCampaignOutcome(
            projector_identity_digest=self.identity_digest,
            node_digest=node.node_digest,
            campaign_digest=result.spec.campaign_digest,
            campaign_terminal_digest=result.terminal.campaign_terminal_digest,
            disposition=disposition,
            checked_packet_digest=packet_output.payload_digest,
            successors=successors,
        )

    def _failed(
        self,
        node: AdaptiveNodeSpec,
        result: ResearchCampaignResult,
    ) -> AdaptiveCampaignOutcome:
        return AdaptiveCampaignOutcome(
            projector_identity_digest=self.identity_digest,
            node_digest=node.node_digest,
            campaign_digest=result.spec.campaign_digest,
            campaign_terminal_digest=result.terminal.campaign_terminal_digest,
            disposition=AdaptiveNodeTerminalDisposition.FAILED,
            checked_packet_digest=None,
            successors=(),
        )

    @staticmethod
    def _disposition(
        packet: AdaptiveResearchPacket,
        verdict: ResearchCheckVerdict,
    ) -> AdaptiveNodeTerminalDisposition:
        if packet.status is AdaptivePacketStatus.BLOCKED:
            return AdaptiveNodeTerminalDisposition.BLOCKED
        if packet.status is AdaptivePacketStatus.EXHAUSTED:
            return AdaptiveNodeTerminalDisposition.EXHAUSTED
        if packet.status is AdaptivePacketStatus.INCONCLUSIVE:
            return AdaptiveNodeTerminalDisposition.BLOCKED
        if verdict is not ResearchCheckVerdict.VALID_CANDIDATE:
            return AdaptiveNodeTerminalDisposition.FAILED
        return AdaptiveNodeTerminalDisposition.PROGRESS

    def _successors(
        self,
        source: AdaptiveNodeSpec,
        packet: AdaptiveResearchPacket,
    ) -> tuple[AdaptiveProjectedSuccessor, ...]:
        state = self.adaptive_journal.resume(source.exploration_digest)
        materialized = {
            item.node_digest: item for item in state.materialized_nodes
        }
        semantic_nodes = {
            item.semantic_dedup_key: item for item in state.materialized_nodes
        }
        local_nodes: dict[str, AdaptiveNodeSpec] = {}
        projected: list[AdaptiveProjectedSuccessor] = []
        for ordinal, intent in enumerate(packet.successor_intents):
            dependencies = tuple(
                sorted(
                    {
                        *intent.existing_dependency_node_digests,
                        *(
                            local_nodes[item].node_digest
                            for item in intent.local_sibling_dependency_ids
                        ),
                    }
                )
            )
            missing = set(intent.existing_dependency_node_digests) - set(materialized)
            if missing:
                raise AdaptiveNodeCampaignError(
                    "checked successor intent references an unavailable node"
                )
            projected_item = AdaptiveProjectedSuccessor(
                ordinal=ordinal,
                kind=_INTENT_KIND_TO_NODE_KIND[intent.kind],
                objective=intent.objective,
                display_label=self._display_label(intent),
                expected_output=intent.expected_output,
                checker_capability=(
                    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY
                ),
                checker_identity_digest=self._successor_checker_identity(
                    source, _INTENT_KIND_TO_NODE_KIND[intent.kind], ordinal=ordinal, packet=packet),
                priority=intent.priority_hint,
                requested_budget=self._intent_budget(intent),
                rationale=intent.rationale,
                dependency_node_digests=dependencies,
            )
            projected.append(projected_item)
            prospective = self._prospective_node(
                state=state,
                source=source,
                projected=projected_item,
                prior_local_nodes=local_nodes,
            )
            resolved_local = semantic_nodes.get(
                prospective.semantic_dedup_key,
                prospective,
            )
            self._bind_successor(source, projected_item, prospective)
            local_nodes[intent.local_id] = resolved_local
            semantic_nodes.setdefault(
                prospective.semantic_dedup_key,
                prospective,
            )
            materialized[resolved_local.node_digest] = resolved_local
        if self.convergence:
            integration = self._rolling_integration(state, source, packet, len(projected))
            if integration is not None:
                projected.append(integration)
                prospective = self._prospective_node(state=state, source=source, projected=integration, prior_local_nodes=local_nodes)
                self._bind_successor(source, integration, prospective)
        return tuple(projected)

    def _intent_budget(self, intent):
        if not self.convergence or intent.budget_hint is None:
            return self.successor_budget
        hint, cap = intent.budget_hint, self.successor_budget
        # A model's estimate omits startup, tool round trips, and finalization.
        # Preserve useful short-task hints without creating two-minute xhigh
        # nodes that cannot even submit their work. Explicit smaller campaign
        # caps still win; no hint can enlarge the operator's allocation.
        return AdaptiveNodeBudget(
            max_wall_time_ms=min(cap.max_wall_time_ms, max(600_000, hint.max_wall_time_ms)),
            max_tool_calls=min(cap.max_tool_calls, max(64, hint.max_tool_calls)),
            max_search_events=min(cap.max_search_events, max(8, hint.max_search_events)),
            # Keep the operator's retention allowance: the model estimates its
            # prose, not the mandatory execution observation and checkpoint.
            # A 1-MiB hint would otherwise be consumed entirely by that reserve.
            max_output_bytes=cap.max_output_bytes,
        )

    def _rolling_integration(self, state, source, packet, ordinal):
        """One refresh per eight checked sources, using the same worker pool."""
        if source.kind in {AdaptiveNodeKind.SYNTHESIZE, AdaptiveNodeKind.JOIN} or ordinal >= state.spec.budget.max_children_per_node:
            return None
        checked = [t for t in state.node_terminals if t.checked_packet_digest is not None]
        if (len(checked) + 1) % 8 or not packet.progress_claims:
            return None
        nodes = {n.node_digest: n for n in state.materialized_nodes}
        # Small exact prerequisites; campaign-wide memory supplies other claims.
        candidates = [t.node_digest for t in checked if t.node_digest != source.node_digest]
        candidates.sort(key=lambda key: (nodes[key].kind in {AdaptiveNodeKind.SYNTHESIZE, AdaptiveNodeKind.JOIN},
                                         nodes[key].priority), reverse=True)
        dependencies = tuple(sorted(candidates[:3]))
        kind = AdaptiveNodeKind.SYNTHESIZE
        return AdaptiveProjectedSuccessor(
            ordinal=ordinal, kind=kind,
            objective=f"Update the campaign's strongest theorem package after checked source {len(checked) + 1}. "
                      "Use campaign memory to select the strongest root-relevant result and retrieve the exact proofs "
                      "of its dependencies, including counterevidence. Write one self-contained argument with all hypotheses, "
                      "or identify the precise missing step; do not concatenate summaries. Reconcile refutations and obsolete "
                      "proof versions before using them. Publish a dependency-annotated theorem package and at most a few "
                      "high-leverage gap-closing successors. Prefer a broad reusable lemma over another narrow case when it "
                      "would close the root bottleneck. Select at most two focus_claims in the discovery notebook, "
                      "with precise open_gaps and exact depends_on. Keep a readable complete partial theorem alongside "
                      "the ambitious unfinished argument. Reallocate follow-up effort based on new mathematics, "
                      "prior-art differences and decisive obstructions, not activity or claim counts. "
                      "Do mathematics, not a provenance audit.",
            display_label=f"Rolling theorem package {len(checked) + 1}",
            expected_output="A self-contained theorem-progress.md with proof/evidence, conflicts, limitations, and focused gap-closing successors.",
            checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=self._successor_checker_identity(source, kind, ordinal=ordinal, packet=packet),
            priority=850, requested_budget=self.successor_budget,
            rationale="Periodic mathematical integration prevents useful partial results remaining isolated until the deadline.",
            dependency_node_digests=dependencies)

    def _successor_checker_identity(self, source: AdaptiveNodeSpec, kind: AdaptiveNodeKind, *, ordinal: int, packet) -> str:
        """Choose the route before hashing siblings and resolving dependencies."""
        return self.checker_identity_digest

    def _bind_successor(self, source, projected, prospective):
        """Optional durable placement binding; ordinary single-profile projection is pure."""

    @staticmethod
    def _display_label(intent: AdaptiveSuccessorIntent) -> str:
        prefix = (
            f"{intent.kind.value.replace('_', ' ').title()} "
            f"[{intent.local_id}]"
        )
        available = max(1, 1024 - len(prefix.encode("utf-8")) - 2)
        objective = intent.objective.encode("utf-8")[:available].decode(
            "utf-8",
            errors="ignore",
        )
        return f"{prefix}: {objective}".strip()

    def _prospective_node(
        self,
        *,
        state,
        source: AdaptiveNodeSpec,
        projected: AdaptiveProjectedSuccessor,
        prior_local_nodes: Mapping[str, AdaptiveNodeSpec],
    ) -> AdaptiveNodeSpec:
        known = {item.node_digest: item for item in state.materialized_nodes}
        for local in prior_local_nodes.values():
            previous = known.setdefault(local.node_digest, local)
            if previous != local:
                raise AdaptiveNodeCampaignError(
                    "local successor identity collides with another node"
                )
        parents = (source.node_digest,)
        references = tuple(sorted({*parents, *projected.dependency_node_digests}))
        try:
            depth = 1 + max(known[item].depth for item in references)
        except KeyError as exc:
            raise AdaptiveNodeCampaignError(
                "prospective successor dependency is unavailable"
            ) from exc
        semantic = adaptive_semantic_dedup_key(
            kind=projected.kind,
            objective=projected.objective,
            expected_output=projected.expected_output,
            prerequisite_node_digests=references,
            checker_capability=projected.checker_capability,
            checker_identity_digest=projected.checker_identity_digest,
            coordinator_policy_digest=state.spec.coordinator_policy_digest,
        )
        return AdaptiveNodeSpec(
            exploration_digest=source.exploration_digest,
            root_node_digest=state.root_node.node_digest,
            parent_node_digests=parents,
            dependency_node_digests=projected.dependency_node_digests,
            depth=depth,
            semantic_dedup_key=semantic,
            objective=projected.objective,
            display_label=projected.display_label,
            kind=projected.kind,
            expected_output=projected.expected_output,
            checker_capability=projected.checker_capability,
            checker_identity_digest=projected.checker_identity_digest,
            priority=projected.priority,
            requested_budget=projected.requested_budget,
        ).with_digest()


__all__ = [
    "ADAPTIVE_GRAPH_CONTEXT_MEDIA_TYPE",
    "ADAPTIVE_NODE_ACTION_KIND",
    "ADAPTIVE_NODE_ADAPTER_ID",
    "ADAPTIVE_NODE_CAMPAIGN_PROFILE",
    "ADAPTIVE_NODE_EXECUTION_PROFILE",
    "ADAPTIVE_NODE_EXECUTION_PROFILE_MEDIA_TYPE",
    "ADAPTIVE_NODE_SPEC_MEDIA_TYPE",
    "ADAPTIVE_NODE_STRATEGY_ID",
    "ADAPTIVE_PACKET_CONTRACT_MEDIA_TYPE",
    "ADAPTIVE_PACKET_CONTRACT_PROFILE",
    "ADAPTIVE_PACKET_EMITTER_MEDIA_TYPE",
    "ADAPTIVE_PACKET_OUTCOME_PROJECTOR_PROFILE",
    "AdaptiveCodexNodeCampaignFactory",
    "AdaptiveNodeCampaignAdapter",
    "AdaptiveNodeCampaignError",
    "AdaptiveNodeCampaignMaterial",
    "AdaptiveNodeExecutionProfile",
    "AdaptivePacketOutcomeProjector",
    "adaptive_packet_contract_payload",
]
