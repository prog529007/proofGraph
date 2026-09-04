"""Frozen A/B/C campaign plan for Total Coloring theorem-scale research.

The objects here are target-owned planning records.  They do not extend the
generic runtime and they create no mathematical authority.  A wave runner
receives a :class:`TotalColoringWaveResolution` and calls
``materialize_total_coloring_wave_runner_payload``; that payload contains the
exact artifact digests, stage order, strategy IDs, prompts, concurrency, and
budgets to launch.  The runner therefore does not rewrite prompts or infer
dependencies at launch time.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, ClassVar, Final, Mapping

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest


PLAN_PROFILE: Final[str] = "proofgraph.targets/TotalColoringTheoremScalePlan@1"
WAVE_PROFILE: Final[str] = "proofgraph.targets/TotalColoringTheoremScaleWave@1"
RESOLUTION_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveResolution@1"
)
RUNNER_PROFILE: Final[str] = "proofgraph.targets/TotalColoringWaveRunnerInput@1"
DECISION_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScalePromotionDecision@1"
)
PLAN_ID: Final[str] = "total-coloring-delta6-theorem-scale-v1"

WAVE_A: Final[str] = "wave-a-local-obligations"
WAVE_B: Final[str] = "wave-b-grouped-synthesis"
WAVE_C: Final[str] = "wave-c-global-architecture"
EXTERNAL_WAVE: Final[str] = "external-frozen-inputs"
WAVE_IDS: Final[tuple[str, ...]] = (WAVE_A, WAVE_B, WAVE_C)

WORKER_COUNT: Final[int] = 4
MAX_ACTIVE_LEASES: Final[int] = 4
MAX_MODEL_ACTIONS: Final[int] = 64
ATTEMPT_WALL_TIME_MS: Final[int] = 45 * 60 * 1000
MAX_TOOL_CALLS_PER_MODEL_ACTION: Final[int] = 64
MAX_NETWORK_REQUESTS_PER_MODEL_ACTION: Final[int] = 64

TARGET_MEDIA: Final[str] = "application/vnd.proofgraph.total-coloring-target+json"
GRAPH_MEDIA: Final[str] = "application/vnd.proofgraph.simple-graph+json"
PARTIAL_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-partial-coloring+json"
)
CONFIG_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-distinguished-configuration+json"
)
EXTENSION_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-partial-extension+json"
)
HANDOFF_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-recoloring-handoff+json"
)
LEMMA_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-lemma-candidate+json"
)
SKEPTIC_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-skeptic-report+json"
)
SYNTHESIS_PROPOSAL_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-proposal+json"
)
SYNTHESIS_REVISION_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-revision+json"
)
CRITIC_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-critique+json"
)

# (source wave, source campaign, source role, media type)
ArtifactRequirement = tuple[str, str, str, str]
# ArtifactRequirement followed by the exact CAS payload digest.
ArtifactBinding = tuple[str, str, str, str, str]
# (output role, media type)
OutputSpec = tuple[str, str]
# (stage ID, maximum model actions)
StageLimit = tuple[str, int]
# (metric ID, comparator, threshold, failure stop rule)
Metric = tuple[str, str, int, str]

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,159}\Z")
_MAX_WIRE_BYTES = 8 * 1024 * 1024


class TotalColoringTheoremScalePlanError(ValueError):
    """A plan, resolution, runner input, or decision is not exactly frozen."""


def _fail(message: str) -> None:
    raise TotalColoringTheoremScalePlanError(message)


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} is not a canonical token")
    return value


def _text(value: object, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value.encode("utf-8")) > 16 * 1024
    ):
        _fail(f"{label} is not bounded canonical text")
    return value


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScalePlanError(
            f"{label} is not a canonical SHA-256 digest"
        ) from exc


def _exact(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        _fail(f"{label} has inexact fields")
    return value


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("JSON contains a duplicate object key")
        result[key] = value
    return result


def _canonical_object(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > _MAX_WIRE_BYTES:
        _fail(f"{label} bytes are empty or oversized")
    try:
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=_no_duplicate_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TotalColoringTheoremScalePlanError(f"{label} is not JSON") from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail(f"{label} is not one canonical JSON object")
    return raw


def _sorted_unique_tokens(values: tuple[str, ...], label: str) -> None:
    if type(values) is not tuple or any(
        _token(value, f"{label} item") != value for value in values
    ):
        _fail(f"{label} is malformed")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} is not sorted and unique")


def _requirements(values: tuple[ArtifactRequirement, ...], label: str) -> None:
    if type(values) is not tuple:
        _fail(f"{label} is malformed")
    keys: list[tuple[str, str, str]] = []
    for index, item in enumerate(values):
        if type(item) is not tuple or len(item) != 4:
            _fail(f"{label}[{index}] is malformed")
        wave, campaign, role, media = item
        _token(wave, f"{label}[{index}] wave")
        _token(campaign, f"{label}[{index}] campaign")
        _token(role, f"{label}[{index}] role")
        _text(media, f"{label}[{index}] media type")
        keys.append((wave, campaign, role))
    if tuple(keys) != tuple(sorted(set(keys))):
        _fail(f"{label} is not sorted and unique")


def _outputs(values: tuple[OutputSpec, ...], label: str) -> None:
    if type(values) is not tuple or not values:
        _fail(f"{label} is empty or malformed")
    roles: list[str] = []
    for index, item in enumerate(values):
        if type(item) is not tuple or len(item) != 2:
            _fail(f"{label}[{index}] is malformed")
        role, media = item
        roles.append(_token(role, f"{label}[{index}] role"))
        _text(media, f"{label}[{index}] media type")
    if tuple(roles) != tuple(sorted(set(roles))):
        _fail(f"{label} is not sorted and unique")


def _stage_limits(values: tuple[StageLimit, ...], maximum: int, label: str) -> None:
    if type(values) is not tuple or not values:
        _fail(f"{label} is empty or malformed")
    stage_ids: list[str] = []
    total = 0
    for index, item in enumerate(values):
        if type(item) is not tuple or len(item) != 2:
            _fail(f"{label}[{index}] is malformed")
        stage_id, actions = item
        stage_ids.append(_token(stage_id, f"{label}[{index}] ID"))
        if type(actions) is not int or not 0 <= actions <= 4:
            _fail(f"{label}[{index}] has an invalid action limit")
        total += actions
    if len(stage_ids) != len(set(stage_ids)) or total != maximum:
        _fail(f"{label} does not match its campaign model-action limit")


def _require_authority_inert(
    profile: object,
    expected_profile: str,
    schema_version: object,
    authority_effect: object,
    mathematical_authority: object,
    closure_created: object,
    universal_coverage_claimed: object,
) -> None:
    if (
        profile != expected_profile
        or schema_version != 1
        or authority_effect != "none"
        or mathematical_authority is not False
        or closure_created is not False
        or universal_coverage_claimed is not False
    ):
        _fail("research plan authority boundary changed")


@dataclass(frozen=True, slots=True)
class TotalColoringObligationBlueprint:
    obligation_id: str
    synthesis_group_id: str
    configuration_kind: str
    objective: str
    required_inputs: tuple[OutputSpec, ...]

    def __post_init__(self) -> None:
        _token(self.obligation_id, "obligation ID")
        _token(self.synthesis_group_id, "obligation synthesis group")
        _token(self.configuration_kind, "obligation configuration kind")
        _text(self.objective, "obligation objective")
        _outputs(self.required_inputs, "obligation required inputs")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "configuration_kind": self.configuration_kind,
            "objective": self.objective,
            "obligation_id": self.obligation_id,
            "required_inputs": [
                {"media_type": media, "role": role}
                for role, media in self.required_inputs
            ],
            "synthesis_group_id": self.synthesis_group_id,
        }


@dataclass(frozen=True, slots=True)
class TotalColoringCampaignBlueprint:
    campaign_id: str
    wave_id: str
    campaign_kind: str
    objective: str
    runner_recipe_id: str
    source_campaign_ids: tuple[str, ...]
    required_artifacts: tuple[ArtifactRequirement, ...]
    outputs: tuple[OutputSpec, ...]
    stage_limits: tuple[StageLimit, ...]
    maximum_model_actions: int

    def __post_init__(self) -> None:
        _token(self.campaign_id, "campaign ID")
        if self.wave_id not in WAVE_IDS:
            _fail("campaign wave is not frozen")
        if self.campaign_kind not in {
            "local-obligation",
            "grouped-synthesis",
            "global-reduction-architecture",
        }:
            _fail("campaign kind is not frozen")
        _text(self.objective, "campaign objective")
        if self.runner_recipe_id not in {
            "total-coloring-local-extension-v1",
            "total-coloring-grouped-synthesis-v1",
            "total-coloring-global-architecture-v1",
        }:
            _fail("campaign runner recipe is not frozen")
        _sorted_unique_tokens(self.source_campaign_ids, "campaign sources")
        _requirements(self.required_artifacts, "campaign requirements")
        _outputs(self.outputs, "campaign outputs")
        if type(self.maximum_model_actions) is not int or not 0 <= self.maximum_model_actions <= 8:
            _fail("campaign model-action limit is invalid")
        _stage_limits(
            self.stage_limits, self.maximum_model_actions, "campaign stage limits"
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "campaign_id": self.campaign_id,
            "campaign_kind": self.campaign_kind,
            "maximum_model_actions": self.maximum_model_actions,
            "objective": self.objective,
            "outputs": [
                {"media_type": media, "role": role} for role, media in self.outputs
            ],
            "required_artifacts": [
                {
                    "media_type": media,
                    "source_campaign_id": campaign,
                    "source_role": role,
                    "source_wave_id": wave,
                }
                for wave, campaign, role, media in self.required_artifacts
            ],
            "runner_recipe_id": self.runner_recipe_id,
            "source_campaign_ids": list(self.source_campaign_ids),
            "stage_limits": [
                {"maximum_model_actions": actions, "stage_id": stage}
                for stage, actions in self.stage_limits
            ],
            "wave_id": self.wave_id,
        }


@dataclass(frozen=True, slots=True)
class TotalColoringWavePlan:
    wave_id: str
    predecessor_wave_id: str | None
    wall_time_ms: int
    maximum_model_actions: int
    campaigns: tuple[TotalColoringCampaignBlueprint, ...]
    worker_count: int = WORKER_COUNT
    maximum_active_leases: int = MAX_ACTIVE_LEASES
    profile: str = WAVE_PROFILE

    def __post_init__(self) -> None:
        if self.wave_id not in WAVE_IDS:
            _fail("wave ID is not frozen")
        expected_predecessor = {WAVE_A: None, WAVE_B: WAVE_A, WAVE_C: WAVE_B}[
            self.wave_id
        ]
        if self.predecessor_wave_id != expected_predecessor:
            _fail("wave predecessor changed")
        if self.worker_count != 4 or self.maximum_active_leases != 4:
            _fail("wave no longer fits the pinned four-worker topology")
        if type(self.wall_time_ms) is not int or self.wall_time_ms <= 0:
            _fail("wave wall budget is invalid")
        if type(self.campaigns) is not tuple or not self.campaigns:
            _fail("wave campaigns are empty or malformed")
        for campaign in self.campaigns:
            if type(campaign) is not TotalColoringCampaignBlueprint:
                _fail("wave campaign has another type")
            campaign.__post_init__()
            if campaign.wave_id != self.wave_id:
                _fail("wave contains a campaign from another wave")
        campaign_ids = tuple(campaign.campaign_id for campaign in self.campaigns)
        if campaign_ids != tuple(sorted(set(campaign_ids))):
            _fail("wave campaigns are not sorted and unique")
        if sum(item.maximum_model_actions for item in self.campaigns) != self.maximum_model_actions:
            _fail("wave model-action budget does not equal campaign limits")
        if self.profile != WAVE_PROFILE:
            _fail("wave profile changed")

    @property
    def required_artifacts(self) -> tuple[ArtifactRequirement, ...]:
        values = tuple(
            sorted(
                requirement
                for campaign in self.campaigns
                for requirement in campaign.required_artifacts
            )
        )
        _requirements(values, "wave requirements")
        return values

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "campaigns": [campaign.to_dict() for campaign in self.campaigns],
            "maximum_active_leases": self.maximum_active_leases,
            "maximum_model_actions": self.maximum_model_actions,
            "predecessor_wave_id": self.predecessor_wave_id,
            "profile": self.profile,
            "wall_time_ms": self.wall_time_ms,
            "wave_id": self.wave_id,
            "worker_count": self.worker_count,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(
        cls, payload: bytes, plan: "TotalColoringTheoremScalePlan"
    ) -> "TotalColoringWavePlan":
        raw = _canonical_object(payload, "wave plan")
        wave_id = raw.get("wave_id")
        if type(wave_id) is not str:
            _fail("wave plan has no wave ID")
        expected = plan.wave(wave_id)
        if payload != expected.to_bytes():
            _fail("wave plan differs from the frozen parent plan")
        return expected


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremScalePlan:
    target_snapshot_digest: str
    obligations: tuple[TotalColoringObligationBlueprint, ...]
    waves: tuple[TotalColoringWavePlan, ...]
    promotion_gates: tuple[tuple[str, str | None, tuple[Metric, ...]], ...]
    plan_id: str = PLAN_ID
    maximum_model_actions: int = MAX_MODEL_ACTIONS
    profile: str = PLAN_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False
    universal_coverage_claimed: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "closure_created",
            "mathematical_authority",
            "maximum_model_actions",
            "obligations",
            "plan_id",
            "profile",
            "promotion_gates",
            "schema_version",
            "target_snapshot_digest",
            "universal_coverage_claimed",
            "waves",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.target_snapshot_digest, "target snapshot")
        if self.plan_id != PLAN_ID or self.maximum_model_actions != 64:
            _fail("top-level frozen plan limits changed")
        _require_authority_inert(
            self.profile,
            PLAN_PROFILE,
            self.schema_version,
            self.authority_effect,
            self.mathematical_authority,
            self.closure_created,
            self.universal_coverage_claimed,
        )
        if type(self.obligations) is not tuple or len(self.obligations) != 12:
            _fail("the plan must contain twelve typed local obligations")
        for obligation in self.obligations:
            if type(obligation) is not TotalColoringObligationBlueprint:
                _fail("plan obligation has another type")
            obligation.__post_init__()
        obligation_ids = tuple(item.obligation_id for item in self.obligations)
        if obligation_ids != tuple(sorted(set(obligation_ids))):
            _fail("plan obligations are not sorted and unique")
        if type(self.waves) is not tuple or tuple(item.wave_id for item in self.waves) != WAVE_IDS:
            _fail("the plan must contain the exact A/B/C wave order")
        for wave in self.waves:
            wave.__post_init__()
        if tuple(len(wave.campaigns) for wave in self.waves) != (12, 3, 1):
            _fail("the plan must contain exactly 12/3/1 campaigns")
        if tuple(wave.maximum_model_actions for wave in self.waves) != (48, 12, 4):
            _fail("wave model-action budgets changed")
        if sum(wave.maximum_model_actions for wave in self.waves) != 64:
            _fail("the aggregate model-action cap changed")
        if type(self.promotion_gates) is not tuple or tuple(
            gate[0] if type(gate) is tuple and gate else None
            for gate in self.promotion_gates
        ) != WAVE_IDS:
            _fail("promotion gates do not cover A/B/C exactly")
        for after, next_wave, metrics in self.promotion_gates:
            if next_wave != {WAVE_A: WAVE_B, WAVE_B: WAVE_C, WAVE_C: None}[after]:
                _fail("promotion gate next wave changed")
            metric_ids: list[str] = []
            for metric_id, comparator, threshold, stop_rule in metrics:
                metric_ids.append(_token(metric_id, "promotion metric ID"))
                if comparator not in {"at-least", "equal"}:
                    _fail("promotion metric comparator changed")
                if type(threshold) is not int or threshold < 0:
                    _fail("promotion metric threshold is invalid")
                _token(stop_rule, "promotion stop rule")
            if tuple(metric_ids) != tuple(sorted(set(metric_ids))):
                _fail("promotion metrics are not sorted and unique")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def wave(self, wave_id: str) -> TotalColoringWavePlan:
        if wave_id not in WAVE_IDS:
            _fail("requested wave is outside the frozen plan")
        return self.waves[WAVE_IDS.index(wave_id)]

    def gate(self, wave_id: str) -> tuple[str, str | None, tuple[Metric, ...]]:
        if wave_id not in WAVE_IDS:
            _fail("requested promotion gate is outside the frozen plan")
        return self.promotion_gates[WAVE_IDS.index(wave_id)]

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "mathematical_authority": self.mathematical_authority,
            "maximum_model_actions": self.maximum_model_actions,
            "obligations": [item.to_dict() for item in self.obligations],
            "plan_id": self.plan_id,
            "profile": self.profile,
            "promotion_gates": [
                {
                    "after_wave_id": after,
                    "metrics": [
                        {
                            "comparator": comparator,
                            "failure_stop_rule": stop_rule,
                            "metric_id": metric_id,
                            "threshold": threshold,
                        }
                        for metric_id, comparator, threshold, stop_rule in metrics
                    ],
                    "next_wave_id": next_wave,
                }
                for after, next_wave, metrics in self.promotion_gates
            ],
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
            "universal_coverage_claimed": self.universal_coverage_claimed,
            "waves": [wave.to_dict() for wave in self.waves],
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringTheoremScalePlan":
        raw = _exact(_canonical_object(payload, "theorem-scale plan"), cls._FIELDS, "plan")
        target_digest = _digest(raw["target_snapshot_digest"], "plan target snapshot")
        expected = _build_plan_for_digest(target_digest)
        if payload != expected.to_bytes():
            _fail("theorem-scale plan differs from the frozen target-owned manifest")
        return expected


@dataclass(frozen=True, slots=True)
class TotalColoringWaveResolution:
    theorem_scale_plan_digest: str
    wave_plan_digest: str
    wave_id: str
    bindings: tuple[ArtifactBinding, ...]
    profile: str = RESOLUTION_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False
    universal_coverage_claimed: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bindings",
            "closure_created",
            "mathematical_authority",
            "profile",
            "schema_version",
            "theorem_scale_plan_digest",
            "universal_coverage_claimed",
            "wave_id",
            "wave_plan_digest",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.theorem_scale_plan_digest, "resolution parent plan")
        _digest(self.wave_plan_digest, "resolution wave plan")
        if self.wave_id not in WAVE_IDS:
            _fail("resolution wave is not frozen")
        keys: list[tuple[str, str, str]] = []
        if type(self.bindings) is not tuple:
            _fail("resolution bindings are malformed")
        for index, item in enumerate(self.bindings):
            if type(item) is not tuple or len(item) != 5:
                _fail(f"resolution binding[{index}] is malformed")
            wave, campaign, role, media, digest = item
            _token(wave, "binding source wave")
            _token(campaign, "binding source campaign")
            _token(role, "binding source role")
            _text(media, "binding media type")
            _digest(digest, "binding payload")
            keys.append((wave, campaign, role))
        if tuple(keys) != tuple(sorted(set(keys))):
            _fail("resolution bindings are not sorted and unique")
        _require_authority_inert(
            self.profile,
            RESOLUTION_PROFILE,
            self.schema_version,
            self.authority_effect,
            self.mathematical_authority,
            self.closure_created,
            self.universal_coverage_claimed,
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bindings": [
                {
                    "media_type": media,
                    "payload_digest": digest,
                    "source_campaign_id": campaign,
                    "source_role": role,
                    "source_wave_id": wave,
                }
                for wave, campaign, role, media, digest in self.bindings
            ],
            "closure_created": self.closure_created,
            "mathematical_authority": self.mathematical_authority,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
            "universal_coverage_claimed": self.universal_coverage_claimed,
            "wave_id": self.wave_id,
            "wave_plan_digest": self.wave_plan_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(
        cls, payload: bytes, plan: TotalColoringTheoremScalePlan
    ) -> "TotalColoringWaveResolution":
        raw = _exact(_canonical_object(payload, "wave resolution"), cls._FIELDS, "resolution")
        rows = raw["bindings"]
        if type(rows) is not list:
            _fail("resolution bindings are not an array")
        bindings: list[ArtifactBinding] = []
        fields = frozenset(
            {
                "media_type",
                "payload_digest",
                "source_campaign_id",
                "source_role",
                "source_wave_id",
            }
        )
        for row in rows:
            item = _exact(row, fields, "resolution binding")
            bindings.append(
                (
                    item["source_wave_id"],
                    item["source_campaign_id"],
                    item["source_role"],
                    item["media_type"],
                    item["payload_digest"],
                )
            )
        expected = resolve_total_coloring_wave(
            plan, raw["wave_id"], tuple(bindings)  # type: ignore[arg-type]
        )
        if payload != expected.to_bytes():
            _fail("wave resolution differs from its frozen plan and bindings")
        return expected


@dataclass(frozen=True, slots=True)
class TotalColoringPromotionDecision:
    theorem_scale_plan_digest: str
    after_wave_id: str
    next_wave_id: str | None
    observed_metrics: tuple[tuple[str, int], ...]
    failed_metric_ids: tuple[str, ...]
    stop_rules: tuple[str, ...]
    promotion_passed: bool
    profile: str = DECISION_PROFILE
    authority_effect: str = "none"
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        _digest(self.theorem_scale_plan_digest, "decision parent plan")
        if self.after_wave_id not in WAVE_IDS:
            _fail("decision wave is not frozen")
        if self.next_wave_id != {WAVE_A: WAVE_B, WAVE_B: WAVE_C, WAVE_C: None}[
            self.after_wave_id
        ]:
            _fail("decision next wave changed")
        metric_ids: list[str] = []
        for metric_id, value in self.observed_metrics:
            metric_ids.append(_token(metric_id, "observed metric ID"))
            if type(value) is not int or value < 0:
                _fail("observed metric value is invalid")
        if tuple(metric_ids) != tuple(sorted(set(metric_ids))):
            _fail("observed metrics are not sorted and unique")
        _sorted_unique_tokens(self.failed_metric_ids, "failed metric IDs")
        _sorted_unique_tokens(self.stop_rules, "decision stop rules")
        if self.promotion_passed != (not self.failed_metric_ids):
            _fail("decision pass bit disagrees with failed metrics")
        if self.promotion_passed != (not self.stop_rules):
            _fail("decision pass bit disagrees with stop rules")
        if (
            self.profile != DECISION_PROFILE
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
        ):
            _fail("promotion decision changed the authority boundary")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "after_wave_id": self.after_wave_id,
            "authority_effect": self.authority_effect,
            "failed_metric_ids": list(self.failed_metric_ids),
            "mathematical_authority": self.mathematical_authority,
            "next_wave_id": self.next_wave_id,
            "observed_metrics": [
                {"metric_id": metric_id, "observed": observed}
                for metric_id, observed in self.observed_metrics
            ],
            "profile": self.profile,
            "promotion_passed": self.promotion_passed,
            "stop_rules": list(self.stop_rules),
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(
        cls, payload: bytes, plan: TotalColoringTheoremScalePlan
    ) -> "TotalColoringPromotionDecision":
        raw = _canonical_object(payload, "promotion decision")
        fields = frozenset(
            {
                "after_wave_id",
                "authority_effect",
                "failed_metric_ids",
                "mathematical_authority",
                "next_wave_id",
                "observed_metrics",
                "profile",
                "promotion_passed",
                "stop_rules",
                "theorem_scale_plan_digest",
            }
        )
        _exact(raw, fields, "promotion decision")
        rows = raw["observed_metrics"]
        if type(rows) is not list:
            _fail("promotion observations are not an array")
        observations: dict[str, int] = {}
        for row in rows:
            item = _exact(row, frozenset({"metric_id", "observed"}), "promotion observation")
            metric_id = item["metric_id"]
            if type(metric_id) is not str or metric_id in observations:
                _fail("promotion observation IDs are malformed or duplicated")
            observations[metric_id] = item["observed"]
        expected = evaluate_total_coloring_promotion(
            plan, raw["after_wave_id"], observations  # type: ignore[arg-type]
        )
        if payload != expected.to_bytes():
            _fail("promotion decision differs from the frozen gate evaluation")
        return expected


_LOCAL_INPUTS: Final[tuple[OutputSpec, ...]] = tuple(
    sorted(
        (
            ("distinguished-configuration", CONFIG_MEDIA),
            ("graph", GRAPH_MEDIA),
            ("partial-total-coloring", PARTIAL_MEDIA),
            ("target-snapshot", TARGET_MEDIA),
        )
    )
)
_LOCAL_OUTPUTS: Final[tuple[OutputSpec, ...]] = tuple(
    sorted(
        (
            ("checked-extension-certificate", EXTENSION_MEDIA),
            ("lemma-candidate", LEMMA_MEDIA),
            ("rich-local-handoff", HANDOFF_MEDIA),
            ("skeptic-report", SKEPTIC_MEDIA),
        )
    )
)
_SYNTHESIS_OUTPUTS: Final[tuple[OutputSpec, ...]] = tuple(
    sorted(
        (
            ("critic-one-report", CRITIC_MEDIA),
            ("critic-two-report", CRITIC_MEDIA),
            ("revised-synthesis", SYNTHESIS_REVISION_MEDIA),
            ("synthesis-proposal", SYNTHESIS_PROPOSAL_MEDIA),
        )
    )
)
_GLOBAL_OUTPUTS: Final[tuple[OutputSpec, ...]] = tuple(
    sorted(
        (
            ("critic-one-report", CRITIC_MEDIA),
            ("critic-two-report", CRITIC_MEDIA),
            ("reduction-architecture", SYNTHESIS_PROPOSAL_MEDIA),
            ("revised-reduction-architecture", SYNTHESIS_REVISION_MEDIA),
        )
    )
)


def _obligations() -> tuple[TotalColoringObligationBlueprint, ...]:
    rows = (
        ("a-alt-fan-endpoint-kempe", "alternating-fan", "kempe-chain", "Test an exact endpoint Kempe swap that should free a color at a degree-six local boundary."),
        ("a-alt-fan-overlap-pressure", "alternating-fan", "tight-local-boundary", "Test interacting alternating components whose overlap constrains a local extension."),
        ("a-alt-fan-single-rotation", "alternating-fan", "recoloring-fan", "Test one bounded fan rotation that extends an exact partial total coloring."),
        ("a-alt-fan-two-edge-chain", "alternating-fan", "incident-edge", "Test a two-edge alternating recoloring chain around one degree-six vertex."),
        ("a-direct-bipartite-neighborhood", "direct-extension", "degree-six-vertex", "Replay a direct extension control in a bipartite degree-six neighborhood."),
        ("a-direct-clique-neighborhood", "direct-extension", "degree-six-vertex", "Replay a direct extension control in the dense K7 neighborhood pattern."),
        ("a-direct-sparse-neighborhood", "direct-extension", "degree-six-vertex", "Replay a direct extension control in a sparse degree-six neighborhood."),
        ("a-direct-star-center", "direct-extension", "degree-six-vertex", "Replay the degree-six star-center extension as a positive semantic control."),
        ("a-tight-edge-palette", "tight-boundary", "incident-edge", "Stress an uncolored incident edge whose endpoint palettes are both tight."),
        ("a-tight-six-neighbor-pressure", "tight-boundary", "degree-six-vertex", "Stress six distinct neighbor-color pressures around one degree-six vertex."),
        ("a-tight-two-component-collision", "tight-boundary", "kempe-chain", "Stress a boundary where two candidate Kempe components collide."),
        ("a-tight-vertex-palette", "tight-boundary", "tight-local-boundary", "Stress a degree-six vertex with a maximally constrained available-color palette."),
    )
    return tuple(
        TotalColoringObligationBlueprint(item, group, kind, objective, _LOCAL_INPUTS)
        for item, group, kind, objective in rows
    )


def _build_plan_for_digest(target_digest: str) -> TotalColoringTheoremScalePlan:
    _digest(target_digest, "target snapshot")
    obligations = _obligations()
    local_campaigns = tuple(
        TotalColoringCampaignBlueprint(
            campaign_id=item.obligation_id,
            wave_id=WAVE_A,
            campaign_kind="local-obligation",
            objective=item.objective,
            runner_recipe_id="total-coloring-local-extension-v1",
            source_campaign_ids=(),
            required_artifacts=tuple(
                sorted(
                    (EXTERNAL_WAVE, item.obligation_id, role, media)
                    for role, media in item.required_inputs
                )
            ),
            outputs=_LOCAL_OUTPUTS,
            stage_limits=(
                ("deterministic-positive-candidate", 0),
                ("dual-semantic-replay", 0),
                ("rich-local-handoff", 0),
                ("lemma-proposal", 2),
                ("skeptic-review", 2),
            ),
            maximum_model_actions=4,
        )
        for item in obligations
    )
    groups = ("alternating-fan", "direct-extension", "tight-boundary")
    synthesis_campaigns: list[TotalColoringCampaignBlueprint] = []
    for group in groups:
        sources = tuple(
            item.obligation_id for item in obligations if item.synthesis_group_id == group
        )
        requirements = tuple(
            sorted(
                (WAVE_A, source, role, media)
                for source in sources
                for role, media in _LOCAL_OUTPUTS
                if role in {"lemma-candidate", "rich-local-handoff", "skeptic-report"}
            )
        )
        synthesis_campaigns.append(
            TotalColoringCampaignBlueprint(
                campaign_id=f"b-{group}-synthesis",
                wave_id=WAVE_B,
                campaign_kind="grouped-synthesis",
                objective=(
                    "Synthesize all four exact local records in this group, obtain an "
                    "independent critique, revise the proposal, and obtain a second "
                    "critique without claiming theorem or lemma truth."
                ),
                runner_recipe_id="total-coloring-grouped-synthesis-v1",
                source_campaign_ids=sources,
                required_artifacts=requirements,
                outputs=_SYNTHESIS_OUTPUTS,
                stage_limits=(("synthesis-proposal", 1), ("critic-one", 1), ("revision", 1), ("critic-two", 1)),
                maximum_model_actions=4,
            )
        )
    syntheses = tuple(synthesis_campaigns)
    synthesis_ids = tuple(item.campaign_id for item in syntheses)
    global_campaign = TotalColoringCampaignBlueprint(
        campaign_id="c-global-reduction-architecture",
        wave_id=WAVE_C,
        campaign_kind="global-reduction-architecture",
        objective=(
            "Construct and twice criticize one explicit global reduction architecture "
            "for maximum-degree-six Total Coloring, naming hypotheses, reducible "
            "configurations, an induction measure, coverage gaps, and formalization-ready "
            "proof obligations."
        ),
        runner_recipe_id="total-coloring-global-architecture-v1",
        source_campaign_ids=synthesis_ids,
        required_artifacts=tuple(
            sorted(
                (WAVE_B, source, role, media)
                for source in synthesis_ids
                for role, media in _SYNTHESIS_OUTPUTS
                if role in {"critic-two-report", "revised-synthesis"}
            )
        ),
        outputs=_GLOBAL_OUTPUTS,
        stage_limits=(("reduction-architecture", 1), ("critic-one", 1), ("revision", 1), ("critic-two", 1)),
        maximum_model_actions=4,
    )
    waves = (
        TotalColoringWavePlan(WAVE_A, None, 6 * 60 * 60 * 1000, 48, local_campaigns),
        TotalColoringWavePlan(WAVE_B, WAVE_A, 3 * 60 * 60 * 1000, 12, syntheses),
        TotalColoringWavePlan(WAVE_C, WAVE_B, 2 * 60 * 60 * 1000, 4, (global_campaign,)),
    )
    common = (
        ("archive-replay-failures", "equal", 0, "stop-archive-replay-failure"),
        ("infrastructure-integrity-failures", "equal", 0, "stop-infrastructure-integrity-failure"),
    )
    gates = (
        (
            WAVE_A,
            WAVE_B,
            tuple(
                sorted(
                    common
                    + (
                        ("completed-local-obligations", "at-least", 12, "stop-incomplete-local-corpus"),
                        ("maximum-overlapping-distinct-campaign-leases", "at-least", 2, "stop-no-distributed-concurrency"),
                        ("unique-checked-rich-handoffs", "at-least", 6, "stop-insufficient-checked-handoffs"),
                    )
                )
            ),
        ),
        (
            WAVE_B,
            WAVE_C,
            tuple(
                sorted(
                    common
                    + (
                        ("exact-cross-campaign-artifact-reuses", "at-least", 2, "stop-insufficient-cross-campaign-reuse"),
                        ("revised-syntheses-with-two-critic-chain", "at-least", 1, "stop-no-critic-tested-synthesis"),
                    )
                )
            ),
        ),
        (
            WAVE_C,
            None,
            tuple(
                sorted(
                    common
                    + (
                        ("human-reviewed-credible-architectures", "at-least", 1, "stop-no-human-reviewed-architecture"),
                        ("revised-architectures-with-two-critic-chain", "at-least", 1, "stop-no-critic-tested-architecture"),
                    )
                )
            ),
        ),
    )
    return TotalColoringTheoremScalePlan(target_digest, obligations, waves, gates)


def build_total_coloring_theorem_scale_plan(
    target_snapshot_payload: bytes,
) -> TotalColoringTheoremScalePlan:
    """Freeze a plan around one exact canonical Total Coloring target snapshot."""

    _canonical_object(target_snapshot_payload, "Total Coloring target snapshot")
    return _build_plan_for_digest(sha256_digest(target_snapshot_payload))


def resolve_total_coloring_wave(
    plan: TotalColoringTheoremScalePlan,
    wave_id: str,
    bindings: tuple[ArtifactBinding, ...],
) -> TotalColoringWaveResolution:
    """Bind exactly every typed external/prior-wave input for one wave."""

    if type(plan) is not TotalColoringTheoremScalePlan:
        raise TypeError("plan must be a TotalColoringTheoremScalePlan")
    plan.__post_init__()
    wave = plan.wave(wave_id)
    if type(bindings) is not tuple:
        raise TypeError("bindings must be a tuple")
    ordered = tuple(sorted(bindings, key=lambda item: item[:3]))
    requirements = wave.required_artifacts
    if tuple(item[:4] for item in ordered) != requirements:
        _fail("bindings differ from the exact typed wave input inventory")
    for source_wave, _campaign, role, _media, digest in ordered:
        _digest(digest, "bound wave input")
        if source_wave == EXTERNAL_WAVE and role == "target-snapshot" and digest != plan.target_snapshot_digest:
            _fail("external target snapshot binding differs from the plan target")
    return TotalColoringWaveResolution(
        theorem_scale_plan_digest=plan.payload_digest,
        wave_plan_digest=sha256_digest(wave.to_bytes()),
        wave_id=wave.wave_id,
        bindings=ordered,
    )


def _runner_stages(campaign: TotalColoringCampaignBlueprint) -> tuple[dict[str, Any], ...]:
    common_suffix = (
        " Consume only the exact digest-bound inputs in this campaign launch. "
        "Preserve source digests in the output, report uncertainty, and create no "
        "proof, closure, or negative-result authority."
    )
    instructions = {
        "deterministic-positive-candidate": "Use the target-owned deterministic solver to construct a positive extension witness for the exact partial coloring and distinguished configuration.",
        "dual-semantic-replay": "Replay the extension with both target-owned semantic checkers; stop this campaign if either rejects it.",
        "rich-local-handoff": "Package the exact graph, partial coloring, configuration, checked extension, boundary assignments, and provenance as a rich local handoff.",
        "lemma-proposal": f"Propose one reusable local extension or recoloring lemma motivated by this checked configuration. Objective: {campaign.objective}",
        "skeptic-review": "Independently stress-test the proposed lemma for missing hypotheses, circularity, known counterexamples, and failure to generalize beyond the exact finite witness.",
        "synthesis-proposal": f"Synthesize every listed source handoff, lemma, and skeptic report into one grouped proposal. Objective: {campaign.objective}",
        "critic-one": "Independently criticize the current proposal, naming exact source digests and concrete blocking obligations.",
        "revision": "Revise the proposal in response to critic one; retain unresolved objections explicitly and preserve all causal source digests.",
        "critic-two": "Independently audit the revised proposal and critic-one response; do not infer truth from agreement or corpus coverage.",
        "reduction-architecture": f"Build one explicit reduction architecture from every listed revised synthesis and second critique. Objective: {campaign.objective}",
    }
    executor_by_stage = {
        "deterministic-positive-candidate": "proofgraph.total-coloring/deterministic-extension@1",
        "dual-semantic-replay": "proofgraph.total-coloring/dual-extension-replay@1",
        "rich-local-handoff": "proofgraph.total-coloring/rich-handoff@2",
        "lemma-proposal": "proofgraph.total-coloring/codex-lemma@1",
        "skeptic-review": "proofgraph.total-coloring/codex-skeptic@1",
        "synthesis-proposal": "proofgraph.total-coloring/codex-synthesis@1",
        "critic-one": "proofgraph.total-coloring/codex-critic@1",
        "revision": "proofgraph.total-coloring/codex-revision@1",
        "critic-two": "proofgraph.total-coloring/codex-critic@1",
        "reduction-architecture": "proofgraph.total-coloring/codex-architecture@1",
    }
    strategy_by_stage = {
        "lemma-proposal": ("codex-local-lemma-v1", "codex-local-lemma-independent-v1"),
        "skeptic-review": ("codex-local-skeptic-v1", "codex-local-skeptic-independent-v1"),
    }
    consumes_by_stage = {
        "deterministic-positive-candidate": ("bound-inputs:*",),
        "dual-semantic-replay": ("bound-inputs:*", "campaign-output:extension-candidate"),
        "rich-local-handoff": ("bound-inputs:*", "campaign-output:checked-extension-certificate"),
        "lemma-proposal": ("bound-inputs:*", "campaign-output:rich-local-handoff"),
        "skeptic-review": ("bound-inputs:*", "campaign-output:lemma-candidate", "campaign-output:rich-local-handoff"),
        "synthesis-proposal": ("bound-inputs:*",),
        "critic-one": ("bound-inputs:*", "campaign-output:synthesis-proposal"),
        "revision": ("bound-inputs:*", "campaign-output:critic-one-report", "campaign-output:synthesis-proposal"),
        "critic-two": ("bound-inputs:*", "campaign-output:critic-one-report", "campaign-output:revised-synthesis"),
        "reduction-architecture": ("bound-inputs:*",),
    }
    if campaign.campaign_kind == "global-reduction-architecture":
        consumes_by_stage = dict(consumes_by_stage)
        consumes_by_stage["critic-one"] = (
            "bound-inputs:*",
            "campaign-output:reduction-architecture",
        )
        consumes_by_stage["revision"] = (
            "bound-inputs:*",
            "campaign-output:critic-one-report",
            "campaign-output:reduction-architecture",
        )
        consumes_by_stage["critic-two"] = (
            "bound-inputs:*",
            "campaign-output:critic-one-report",
            "campaign-output:revised-reduction-architecture",
        )
    produces_by_stage = {
        "deterministic-positive-candidate": "extension-candidate",
        "dual-semantic-replay": "checked-extension-certificate",
        "rich-local-handoff": "rich-local-handoff",
        "lemma-proposal": "lemma-candidate",
        "skeptic-review": "skeptic-report",
        "synthesis-proposal": "synthesis-proposal",
        "critic-one": "critic-one-report",
        "revision": (
            "revised-reduction-architecture"
            if campaign.campaign_kind == "global-reduction-architecture"
            else "revised-synthesis"
        ),
        "critic-two": "critic-two-report",
        "reduction-architecture": "reduction-architecture",
    }
    return tuple(
        {
            "consumes": list(consumes_by_stage[stage]),
            "executor_id": executor_by_stage[stage],
            "instruction": instructions[stage] + common_suffix,
            "maximum_model_actions": maximum,
            "produces_role": produces_by_stage[stage],
            "stage_id": stage,
            "strategy_ids": list(
                strategy_by_stage.get(stage, (f"{campaign.runner_recipe_id}:{stage}",))
            ),
        }
        for stage, maximum in campaign.stage_limits
    )


def materialize_total_coloring_wave_runner_payload(
    plan: TotalColoringTheoremScalePlan,
    resolution: TotalColoringWaveResolution,
) -> bytes:
    """Return the exact launch input consumed by a target-owned wave runner."""

    if type(plan) is not TotalColoringTheoremScalePlan or type(resolution) is not TotalColoringWaveResolution:
        raise TypeError("plan and resolution have the wrong type")
    plan.__post_init__()
    resolution.__post_init__()
    wave = plan.wave(resolution.wave_id)
    if (
        resolution.theorem_scale_plan_digest != plan.payload_digest
        or resolution.wave_plan_digest != sha256_digest(wave.to_bytes())
    ):
        _fail("runner resolution is cross-wired to another plan or wave")
    rebound = resolve_total_coloring_wave(plan, wave.wave_id, resolution.bindings)
    if rebound != resolution:
        _fail("runner resolution changed after exact rebinding")
    by_key = {item[:3]: item for item in resolution.bindings}
    campaigns: list[dict[str, Any]] = []
    for campaign in wave.campaigns:
        inputs = []
        for source_wave, source_campaign, source_role, media in campaign.required_artifacts:
            binding = by_key[(source_wave, source_campaign, source_role)]
            inputs.append(
                {
                    "media_type": media,
                    "payload_digest": binding[4],
                    "source_campaign_id": source_campaign,
                    "source_role": source_role,
                    "source_wave_id": source_wave,
                }
            )
        campaigns.append(
            {
                "campaign_id": campaign.campaign_id,
                "campaign_kind": campaign.campaign_kind,
                "inputs": inputs,
                "maximum_model_actions": campaign.maximum_model_actions,
                "objective": campaign.objective,
                "outputs": [
                    {"media_type": media, "role": role}
                    for role, media in campaign.outputs
                ],
                "runner_recipe_id": campaign.runner_recipe_id,
                "stages": list(_runner_stages(campaign)),
            }
        )
    return canonical_json_bytes(
        {
            "attempt_wall_time_ms": ATTEMPT_WALL_TIME_MS,
            "authority_effect": "none",
            "campaigns": campaigns,
            "mathematical_authority": False,
            "maximum_active_leases": wave.maximum_active_leases,
            "maximum_model_actions": wave.maximum_model_actions,
            "maximum_model_network_requests_per_action": MAX_NETWORK_REQUESTS_PER_MODEL_ACTION,
            "maximum_model_tool_calls_per_action": MAX_TOOL_CALLS_PER_MODEL_ACTION,
            "profile": RUNNER_PROFILE,
            "schema_version": 1,
            "theorem_scale_plan_digest": plan.payload_digest,
            "wall_time_ms": wave.wall_time_ms,
            "wave_id": wave.wave_id,
            "wave_plan_digest": resolution.wave_plan_digest,
            "wave_resolution_digest": resolution.payload_digest,
            "worker_count": wave.worker_count,
        }
    )


def verify_total_coloring_wave_runner_payload(
    plan: TotalColoringTheoremScalePlan,
    resolution: TotalColoringWaveResolution,
    payload: bytes,
) -> None:
    """Fail closed unless runner input is the exact derived launch payload."""

    _canonical_object(payload, "wave runner input")
    if payload != materialize_total_coloring_wave_runner_payload(plan, resolution):
        _fail("wave runner input differs from the exact plan resolution")


def evaluate_total_coloring_promotion(
    plan: TotalColoringTheoremScalePlan,
    after_wave_id: str,
    observations: Mapping[str, int],
) -> TotalColoringPromotionDecision:
    """Evaluate the exact wave gate; missing and extra metrics fail closed."""

    if type(plan) is not TotalColoringTheoremScalePlan:
        raise TypeError("plan must be a TotalColoringTheoremScalePlan")
    plan.__post_init__()
    if not isinstance(observations, Mapping):
        raise TypeError("observations must be a mapping")
    after, next_wave, metrics = plan.gate(after_wave_id)
    expected_ids = tuple(metric[0] for metric in metrics)
    if tuple(sorted(observations)) != expected_ids or any(
        type(key) is not str for key in observations
    ):
        _fail("promotion observations differ from the exact metric inventory")
    observed: list[tuple[str, int]] = []
    failed: list[str] = []
    stop_rules: list[str] = []
    for metric_id, comparator, threshold, stop_rule in metrics:
        value = observations[metric_id]
        if type(value) is not int or value < 0:
            _fail("promotion metric observation is invalid")
        observed.append((metric_id, value))
        passed = value >= threshold if comparator == "at-least" else value == threshold
        if not passed:
            failed.append(metric_id)
            stop_rules.append(stop_rule)
    return TotalColoringPromotionDecision(
        theorem_scale_plan_digest=plan.payload_digest,
        after_wave_id=after,
        next_wave_id=next_wave,
        observed_metrics=tuple(observed),
        failed_metric_ids=tuple(sorted(failed)),
        stop_rules=tuple(sorted(stop_rules)),
        promotion_passed=not failed,
    )


__all__ = [
    "ArtifactBinding",
    "ArtifactRequirement",
    "EXTERNAL_WAVE",
    "MAX_MODEL_ACTIONS",
    "PLAN_ID",
    "TotalColoringCampaignBlueprint",
    "TotalColoringObligationBlueprint",
    "TotalColoringPromotionDecision",
    "TotalColoringTheoremScalePlan",
    "TotalColoringTheoremScalePlanError",
    "TotalColoringWavePlan",
    "TotalColoringWaveResolution",
    "WAVE_A",
    "WAVE_B",
    "WAVE_C",
    "WAVE_IDS",
    "build_total_coloring_theorem_scale_plan",
    "evaluate_total_coloring_promotion",
    "materialize_total_coloring_wave_runner_payload",
    "resolve_total_coloring_wave",
    "verify_total_coloring_wave_runner_payload",
]
