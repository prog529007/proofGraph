"""Semantic archive index and reopen drill for adaptive explorations.

The existing distributed archive already snapshots the complete authority
ledger and CAS byte-for-byte.  Its public launch manifest describes only the
startup campaign inventory, however, so it cannot by itself prove that every
dynamically created child campaign still matches an adaptive exploration DAG.

This module appends one authority-inert index to that same ledger before an
archive is taken.  Verification replays the adaptive DAG and every activated
child journal, then requires the current projection to equal the retained
index exactly.  Keeping the index in the authority ledger means the existing
secret-free archive transports it without adding another mutable database or
archive format.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import ClassVar

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, validate_digest
from proofgraph.errors import IntegrityError
from proofgraph.ledger import CanonicalRecord, SQLiteLedger
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._schema_cache import resolve_strict_model_annotations
from .adaptive import AdaptiveJournal, AdaptiveReplayState
from .journal import ResearchJournal


ADAPTIVE_ARCHIVE_INDEX_RECORD_KIND = "AdaptiveExplorationArchiveIndex"
ADAPTIVE_ARCHIVE_INDEX_PROFILE = "proofgraph.research.adaptive.archive-index/1"
MAX_ADAPTIVE_ARCHIVE_CAMPAIGNS = 100_000


class AdaptiveArchiveIntegrityError(IntegrityError):
    """An adaptive archive index or referenced child journal changed."""


def _fail(message: str) -> None:
    raise AdaptiveArchiveIntegrityError(message)


def _digest(value: object, label: str, *, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise AdaptiveArchiveIntegrityError(
            f"{label} must be a canonical digest"
        ) from exc


def _optional_digest(value: object, label: str) -> None:
    if value is not None:
        _digest(value, label)


def _digests(
    values: tuple[str, ...],
    label: str,
    *,
    maximum: int = MAX_ADAPTIVE_ARCHIVE_CAMPAIGNS,
) -> None:
    if type(values) is not tuple or len(values) > maximum:
        _fail(f"{label} must be a bounded tuple")
    for index, value in enumerate(values):
        _digest(value, f"{label}[{index}]")
    if values != tuple(sorted(set(values))):
        _fail(f"{label} must be sorted and duplicate-free")


def _count(value: object, label: str) -> None:
    if type(value) is not int or not 0 <= value <= MAX_ADAPTIVE_ARCHIVE_CAMPAIGNS:
        _fail(f"{label} is outside its bound")


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveExplorationArchiveIndex(StrictModel):
    """Exact adaptive and child-campaign heads retained before an archive."""

    IDENTITY_FIELD: ClassVar[str] = "index_digest"

    schema_version: int = SCHEMA_VERSION
    index_digest: str = ""
    exploration_digest: str
    root_node_digest: str
    all_node_digests: tuple[str, ...]
    materialized_node_digests: tuple[str, ...]
    active_node_digests: tuple[str, ...]
    activated_campaign_digests: tuple[str, ...]
    campaign_terminal_digests: tuple[str, ...]
    proposal_count: int
    decision_count: int
    activation_count: int
    node_terminal_count: int
    head_proposal_digest: str | None = None
    head_decision_digest: str | None = None
    head_activation_digest: str | None = None
    head_node_terminal_digest: str | None = None
    profile: str = ADAPTIVE_ARCHIVE_INDEX_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _digest(self.index_digest, "adaptive archive index", draft=True)
        _digest(self.exploration_digest, "adaptive archive exploration")
        _digest(self.root_node_digest, "adaptive archive root node")
        for values, label in (
            (self.all_node_digests, "adaptive archive nodes"),
            (self.materialized_node_digests, "adaptive archive materialized nodes"),
            (self.active_node_digests, "adaptive archive active nodes"),
            (self.activated_campaign_digests, "adaptive archive campaigns"),
            (self.campaign_terminal_digests, "adaptive archive campaign terminals"),
        ):
            _digests(values, label)
        if self.root_node_digest not in self.materialized_node_digests:
            _fail("adaptive archive root is not materialized")
        if not set(self.materialized_node_digests).issubset(self.all_node_digests):
            _fail("adaptive archive materialized nodes are absent from all nodes")
        if not set(self.active_node_digests).issubset(
            self.materialized_node_digests
        ):
            _fail("adaptive archive active nodes are not materialized")
        for value, label in (
            (self.proposal_count, "proposal count"),
            (self.decision_count, "decision count"),
            (self.activation_count, "activation count"),
            (self.node_terminal_count, "node terminal count"),
        ):
            _count(value, f"adaptive archive {label}")
        if self.decision_count > self.proposal_count:
            _fail("adaptive archive decisions exceed proposals")
        if self.activation_count != len(self.activated_campaign_digests):
            _fail("adaptive archive activation/campaign counts differ")
        if self.node_terminal_count != len(self.campaign_terminal_digests):
            _fail("adaptive archive terminal counts differ")
        for value, label in (
            (self.head_proposal_digest, "proposal head"),
            (self.head_decision_digest, "decision head"),
            (self.head_activation_digest, "activation head"),
            (self.head_node_terminal_digest, "node-terminal head"),
        ):
            _optional_digest(value, f"adaptive archive {label}")
        for count, head, label in (
            (self.proposal_count, self.head_proposal_digest, "proposal"),
            (self.decision_count, self.head_decision_digest, "decision"),
            (self.activation_count, self.head_activation_digest, "activation"),
            (
                self.node_terminal_count,
                self.head_node_terminal_digest,
                "node terminal",
            ),
        ):
            if (count == 0) != (head is None):
                _fail(f"adaptive archive {label} count/head differ")
        if (
            self.profile != ADAPTIVE_ARCHIVE_INDEX_PROFILE
            or self.authority_effect != NO_AUTHORITY
            or self.closure_created is not False
            or self.authoritative_status_created is not False
        ):
            _fail("adaptive archive index cannot create mathematical authority")


@dataclass(frozen=True, slots=True)
class AdaptiveArchiveVerification:
    """Detached proof that the index and every child journal replayed."""

    index: AdaptiveExplorationArchiveIndex
    child_campaign_count: int
    terminal_child_campaign_count: int
    authority_effect: str = NO_AUTHORITY

    def __post_init__(self) -> None:
        if type(self.index) is not AdaptiveExplorationArchiveIndex:
            _fail("adaptive archive verification index has wrong type")
        self.index.require_valid_digest()
        if (
            type(self.child_campaign_count) is not int
            or self.child_campaign_count != self.index.activation_count
            or type(self.terminal_child_campaign_count) is not int
            or self.terminal_child_campaign_count != self.index.node_terminal_count
            or self.authority_effect != NO_AUTHORITY
        ):
            _fail("adaptive archive verification counts changed")


def _capture_index(
    state: AdaptiveReplayState,
    research_journal: ResearchJournal,
) -> AdaptiveExplorationArchiveIndex:
    """Cross-check child journals and construct the exact current index."""

    activation_by_node = {
        item.node_digest: item for item in state.activations
    }
    terminal_by_node = {
        item.node_digest: item for item in state.node_terminals
    }
    for activation in state.activations:
        try:
            child = research_journal.resume(activation.node_campaign_digest)
        except (KeyError, TypeError, ValueError, IntegrityError) as exc:
            raise AdaptiveArchiveIntegrityError(
                "adaptive archive cannot replay an activated child campaign"
            ) from exc
        if child.spec.root_question_digest != state.spec.root_question_digest:
            _fail("adaptive archive child names another root question")
        terminal = terminal_by_node.get(activation.node_digest)
        if terminal is None:
            if child.campaign_terminal is not None:
                _fail("closed child campaign lacks its adaptive node terminal")
            continue
        if (
            child.campaign_terminal is None
            or child.campaign_terminal.campaign_terminal_digest
            != terminal.campaign_terminal_digest
            or child.campaign_terminal.head_step_terminal_digest
            != terminal.final_step_terminal_digest
            or terminal.activation_digest != activation.activation_digest
            or terminal.campaign_digest != activation.node_campaign_digest
        ):
            _fail("adaptive archive child terminal binding differs")

    # The reducer already ensures every terminal has one activation.  Keep the
    # explicit equality here because this function is the archive trust seam.
    if set(terminal_by_node) - set(activation_by_node):
        _fail("adaptive archive contains a terminal without activation")

    return AdaptiveExplorationArchiveIndex(
        exploration_digest=state.spec.exploration_digest,
        root_node_digest=state.root_node.node_digest,
        all_node_digests=tuple(
            sorted(item.node_digest for item in state.all_nodes)
        ),
        materialized_node_digests=tuple(
            sorted(item.node_digest for item in state.materialized_nodes)
        ),
        active_node_digests=state.active_node_digests,
        activated_campaign_digests=tuple(
            sorted(item.node_campaign_digest for item in state.activations)
        ),
        campaign_terminal_digests=tuple(
            sorted(item.campaign_terminal_digest for item in state.node_terminals)
        ),
        proposal_count=len(state.proposals),
        decision_count=len(state.decisions),
        activation_count=len(state.activations),
        node_terminal_count=len(state.node_terminals),
        head_proposal_digest=(
            None if not state.proposals else state.proposals[-1].proposal_digest
        ),
        head_decision_digest=(
            None if not state.decisions else state.decisions[-1].decision_digest
        ),
        head_activation_digest=(
            None if not state.activations else state.activations[-1].activation_digest
        ),
        head_node_terminal_digest=(
            None
            if not state.node_terminals
            else state.node_terminals[-1].terminal_digest
        ),
    ).with_digest()


def persist_adaptive_archive_index(
    adaptive_journal: AdaptiveJournal,
    research_journal: ResearchJournal,
    exploration_digest: str,
) -> AdaptiveArchiveVerification:
    """Append and independently reload the semantic index before archiving."""

    _require_journals(adaptive_journal, research_journal)
    exploration = _digest(exploration_digest, "adaptive archive exploration")
    index = _capture_index(
        adaptive_journal.resume(exploration),
        research_journal,
    )
    adaptive_journal.ledger.append_record(
        ADAPTIVE_ARCHIVE_INDEX_RECORD_KIND,
        canonical_json_bytes(index.to_dict()),
        identity_field="index_digest",
        expected_id=index.index_digest,
    )
    return verify_adaptive_archive_index(
        adaptive_journal,
        research_journal,
        index.index_digest,
    )


def verify_adaptive_archive_index(
    adaptive_journal: AdaptiveJournal,
    research_journal: ResearchJournal,
    index_digest: str,
) -> AdaptiveArchiveVerification:
    """Replay a restored ledger against one externally retained index ID."""

    _require_journals(adaptive_journal, research_journal)
    identity = _digest(index_digest, "adaptive archive index")
    try:
        record = adaptive_journal.ledger.get_record(identity)
    except KeyError as exc:
        raise AdaptiveArchiveIntegrityError(
            "adaptive archive index is absent from the ledger"
        ) from exc
    retained = _parse_index(record)
    current = _capture_index(
        adaptive_journal.resume(retained.exploration_digest),
        research_journal,
    )
    if current != retained:
        _fail("adaptive exploration changed after its archive index")
    return AdaptiveArchiveVerification(
        index=retained,
        child_campaign_count=len(retained.activated_campaign_digests),
        terminal_child_campaign_count=len(retained.campaign_terminal_digests),
    )


def _require_journals(
    adaptive_journal: AdaptiveJournal,
    research_journal: ResearchJournal,
) -> None:
    if type(adaptive_journal) is not AdaptiveJournal:
        raise TypeError("adaptive archive requires an exact AdaptiveJournal")
    if type(research_journal) is not ResearchJournal:
        raise TypeError("adaptive archive requires an exact ResearchJournal")
    if adaptive_journal.ledger is not research_journal.ledger:
        raise AdaptiveArchiveIntegrityError(
            "adaptive archive journals must share one authority ledger"
        )


def _parse_index(record: CanonicalRecord) -> AdaptiveExplorationArchiveIndex:
    if (
        type(record) is not CanonicalRecord
        or record.kind != ADAPTIVE_ARCHIVE_INDEX_RECORD_KIND
        or record.identity_field != "index_digest"
    ):
        _fail("adaptive archive record kind or identity changed")
    try:
        decoded = json.loads(record.canonical_bytes.decode("utf-8"))
        if canonical_json_bytes(decoded) != record.canonical_bytes:
            _fail("adaptive archive index is not canonical JSON")
        index = AdaptiveExplorationArchiveIndex.from_dict(decoded)
        index.require_valid_digest()
    except (TypeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise AdaptiveArchiveIntegrityError(
            "adaptive archive index is invalid"
        ) from exc
    assert type(index) is AdaptiveExplorationArchiveIndex
    if index.index_digest != record.content_id:
        _fail("adaptive archive ledger/model identities differ")
    return index


resolve_strict_model_annotations(AdaptiveExplorationArchiveIndex)


__all__ = [
    "ADAPTIVE_ARCHIVE_INDEX_PROFILE",
    "ADAPTIVE_ARCHIVE_INDEX_RECORD_KIND",
    "AdaptiveArchiveIntegrityError",
    "AdaptiveArchiveVerification",
    "AdaptiveExplorationArchiveIndex",
    "persist_adaptive_archive_index",
    "verify_adaptive_archive_index",
]
