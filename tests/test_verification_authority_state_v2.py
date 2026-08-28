from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import hashlib
import hmac
import json
import sys
import threading
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest
import proofgraph.verification_authority_state_v2 as authority_state
from proofgraph.verification_authority_state_v2 import (
    MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES,
    MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET,
    MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES,
    TrustedVerifierAuthorityStateStoreV3,
    TrustedVerifierAuthorityStateV3,
    VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM,
    VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
    VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
    VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
    VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
    VerificationAuthorityStateV3Error,
    VerifierAuthorityStateCheckpointV3,
    author_verifier_authority_state_v3,
    create_trusted_verifier_authority_state_store_v3,
    parse_verifier_authority_state_checkpoint_v3,
    parse_verifier_authority_state_snapshot_v3,
    require_trusted_verifier_authority_state_store_v3,
    require_trusted_verifier_authority_state_v3,
    serialize_verifier_authority_state_checkpoint_v3,
    serialize_verifier_authority_state_snapshot_v3,
    verify_verifier_authority_state_v3,
)


_CHECKPOINT_KEY_DOMAIN = (
    b"proofgraph.verifier-authority-state-checkpoint-key/3\x00"
)
_CHECKPOINT_AUTHENTICATION_DOMAIN = (
    b"proofgraph.verifier-authority-state-checkpoint/3\x00"
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _redigest_snapshot(value: dict[str, object]) -> bytes:
    identity = dict(value)
    identity.pop("snapshot_digest", None)
    return canonical_json_bytes(
        {
            **identity,
            "snapshot_digest": sha256_digest(canonical_json_bytes(identity)),
        }
    )


def _external_snapshot_bytes(
    *,
    authority_id: str,
    sequence: int = 0,
    previous_snapshot_digest: str | None = None,
    issued_at: str = "2026-08-27T10:00:00Z",
    valid_from: str = "2026-08-27T10:00:00Z",
    valid_until: str = "2026-08-27T11:00:00Z",
    enabled: tuple[str, ...] = (),
    lifecycles: tuple[dict[str, object], ...] = (),
    revocations: tuple[str, ...] = (),
    **overrides: object,
) -> bytes:
    identity: dict[str, object] = {
        "schema_version": 1,
        "record_type": VERIFIER_AUTHORITY_STATE_V3_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
        "authority_id": authority_id,
        "sequence": sequence,
        "previous_snapshot_digest": previous_snapshot_digest,
        "issued_at": issued_at,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "state_semantics": VERIFIER_AUTHORITY_STATE_V3_SEMANTICS,
        "complete": True,
        "enabled_approval_digests": list(enabled),
        "approval_lifecycles": list(lifecycles),
        "trusted_revocation_digests": list(revocations),
        "authority_effect": VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT,
    }
    identity.update(overrides)
    return _redigest_snapshot(identity)


def _authenticated(
    snapshot_bytes: bytes,
    key: bytes,
) -> tuple[TrustedVerifierAuthorityStateV3, VerifierAuthorityStateCheckpointV3, bytes]:
    """Model an external checkpoint writer for adversarial transition tests."""

    inert = parse_verifier_authority_state_snapshot_v3(snapshot_bytes)
    identity = {
        "schema_version": 1,
        "record_type": VERIFIER_AUTHORITY_STATE_V3_CHECKPOINT_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V3_FORMAT_PROFILE,
        "authority_id": inert.authority_id,
        "sequence": inert.sequence,
        "snapshot_digest": inert.snapshot_digest,
        "authentication_algorithm": (
            VERIFIER_AUTHORITY_STATE_V3_AUTHENTICATION_ALGORITHM
        ),
        "rollback_requirement": VERIFIER_AUTHORITY_STATE_V3_ROLLBACK_REQUIREMENT,
        "external_retention_required": True,
    }
    checkpoint_digest = sha256_digest(canonical_json_bytes(identity))
    authenticated = {**identity, "checkpoint_digest": checkpoint_digest}
    derived_key = hmac.new(
        key,
        _CHECKPOINT_KEY_DOMAIN + inert.authority_id.encode("ascii"),
        hashlib.sha256,
    ).digest()
    tag = "hmac-sha256:" + hmac.new(
        derived_key,
        _CHECKPOINT_AUTHENTICATION_DOMAIN + canonical_json_bytes(authenticated),
        hashlib.sha256,
    ).hexdigest()
    checkpoint_bytes = canonical_json_bytes(
        {**authenticated, "authentication_tag": tag}
    )
    checkpoint = parse_verifier_authority_state_checkpoint_v3(
        checkpoint_bytes,
        authentication_key=key,
    )
    trusted = verify_verifier_authority_state_v3(
        snapshot_bytes,
        authentication_key=key,
        trusted_checkpoint=checkpoint,
    )
    return trusted, checkpoint, checkpoint_bytes


class VerifierAuthorityStateV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = b"authority-state-test-key:" + b"k" * 40
        self.authority_id = sha256_digest(
            f"authority-domain:{self.id()}".encode("utf-8")
        ).removeprefix("sha256:")
        self.approval = _digest("approval-a")
        self.second_approval = _digest("approval-b")
        self.revocation = _digest("revocation-a")
        self.snapshot_bytes, self.checkpoint_bytes = (
            author_verifier_authority_state_v3(
                authentication_key=self.key,
                authority_id=self.authority_id,
                issued_at="2026-08-27T09:59:00Z",
                valid_from="2026-08-27T10:00:00Z",
                valid_until="2026-08-27T11:00:00Z",
                enabled_approval_digests=(self.approval,),
                trusted_revocation_digests=(),
            )
        )

    def _trusted(
        self,
        snapshot_bytes: bytes | None = None,
        checkpoint_bytes: bytes | None = None,
    ) -> tuple[TrustedVerifierAuthorityStateV3, VerifierAuthorityStateCheckpointV3]:
        selected_snapshot = self.snapshot_bytes if snapshot_bytes is None else snapshot_bytes
        selected_checkpoint = (
            self.checkpoint_bytes if checkpoint_bytes is None else checkpoint_bytes
        )
        checkpoint = parse_verifier_authority_state_checkpoint_v3(
            selected_checkpoint,
            authentication_key=self.key,
        )
        return (
            verify_verifier_authority_state_v3(
                selected_snapshot,
                authentication_key=self.key,
                trusted_checkpoint=checkpoint,
            ),
            checkpoint,
        )

    def _successor(
        self,
        *,
        enabled: tuple[str, ...],
        revocations: tuple[str, ...] = (),
        issued_at: str = "2026-08-27T10:14:00Z",
        valid_from: str = "2026-08-27T10:15:00Z",
        valid_until: str = "2026-08-27T11:15:00Z",
        predecessor: tuple[bytes, bytes] | None = None,
    ) -> tuple[bytes, bytes]:
        previous = (
            (self.snapshot_bytes, self.checkpoint_bytes)
            if predecessor is None
            else predecessor
        )
        return author_verifier_authority_state_v3(
            authentication_key=self.key,
            issued_at=issued_at,
            valid_from=valid_from,
            valid_until=valid_until,
            enabled_approval_digests=tuple(sorted(enabled)),
            trusted_revocation_digests=tuple(sorted(revocations)),
            previous_snapshot_bytes=previous[0],
            previous_checkpoint_bytes=previous[1],
        )

    def test_exact_snapshot_checkpoint_and_process_seal_round_trip(self) -> None:
        inert = parse_verifier_authority_state_snapshot_v3(self.snapshot_bytes)
        self.assertEqual(
            serialize_verifier_authority_state_snapshot_v3(inert),
            self.snapshot_bytes,
        )
        self.assertEqual(inert.record_type, "proofgraph.verifier-authority-state/3")
        self.assertEqual(inert.enabled_approval_digests, (self.approval,))
        lifecycle = inert.approval_lifecycles[0]
        self.assertEqual(lifecycle.approval_digest, self.approval)
        self.assertEqual(lifecycle.enabled_at, inert.valid_from)
        self.assertIsNone(lifecycle.disabled_at)

        trusted, checkpoint = self._trusted()
        self.assertIs(require_trusted_verifier_authority_state_v3(trusted), trusted)
        self.assertEqual(checkpoint.snapshot_digest, trusted.snapshot_digest)
        self.assertEqual(
            serialize_verifier_authority_state_checkpoint_v3(
                checkpoint,
                authentication_key=self.key,
            ),
            self.checkpoint_bytes,
        )
        self.assertTrue(trusted.enables_approval(self.approval))
        self.assertTrue(
            trusted.approval_enabled_at(self.approval, "2026-08-27T10:30:00Z")
        )
        self.assertFalse(trusted.trusts_revocation(self.revocation))
        self.assertEqual(trusted.state_semantics, "complete-replacement")
        self.assertTrue(trusted.complete)
        self.assertNotIn(self.key.decode("ascii"), repr(checkpoint))
        self.assertNotIn(self.key.decode("ascii"), repr(trusted))

    def test_snapshot_parser_rejects_noncanonical_ambiguous_and_old_state(self) -> None:
        decoded = json.loads(self.snapshot_bytes)
        attacks = [
            b" " + self.snapshot_bytes,
            self.snapshot_bytes + b"\n",
            b'{"schema_version":1,' + self.snapshot_bytes.removeprefix(b"{"),
            b"[" * 12 + b"0" + b"]" * 12,
            b"x" * (MAX_VERIFIER_AUTHORITY_STATE_V3_BYTES + 1),
        ]
        for attack in attacks:
            with self.subTest(attack=attack[:80]):
                with self.assertRaises(VerificationAuthorityStateV3Error):
                    parse_verifier_authority_state_snapshot_v3(attack)

        for field, value in (
            ("complete", False),
            ("state_semantics", "delta"),
            ("sequence", 1.0),
            ("record_type", "proofgraph.verifier-authority-state/2"),
        ):
            with self.subTest(field=field):
                mutated = dict(decoded)
                mutated[field] = value
                with self.assertRaises(VerificationAuthorityStateV3Error):
                    parse_verifier_authority_state_snapshot_v3(
                        _redigest_snapshot(mutated)
                    )

        unknown = dict(decoded)
        unknown["records_are_trusted"] = True
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "unknown"):
            parse_verifier_authority_state_snapshot_v3(canonical_json_bytes(unknown))

        tampered = dict(decoded)
        tampered["trusted_revocation_digests"] = [self.revocation]
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "digest"):
            parse_verifier_authority_state_snapshot_v3(canonical_json_bytes(tampered))

    def test_snapshot_requires_ordered_and_bounded_live_lease(self) -> None:
        for overrides in (
            {
                "issued_at": "2026-08-27T10:00:01Z",
                "valid_from": "2026-08-27T10:00:00Z",
            },
            {
                "valid_from": "2026-08-27T10:00:00Z",
                "valid_until": "2026-08-27T10:00:00Z",
            },
            {
                "valid_from": "2026-08-27T10:00:01Z",
                "valid_until": "2026-08-27T10:00:00Z",
            },
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(
                    VerificationAuthorityStateV3Error,
                    "issued_at <= valid_from < valid_until",
                ):
                    parse_verifier_authority_state_snapshot_v3(
                        _external_snapshot_bytes(
                            authority_id=self.authority_id,
                            **overrides,
                        )
                    )

        exact_maximum = parse_verifier_authority_state_snapshot_v3(
            _external_snapshot_bytes(
                authority_id=self.authority_id,
                valid_from="2026-08-27T10:00:00Z",
                valid_until="2026-08-28T10:00:00Z",
            )
        )
        self.assertEqual(exact_maximum.valid_until, "2026-08-28T10:00:00Z")

        with self.assertRaisesRegex(
            VerificationAuthorityStateV3Error,
            "live lease exceeds its hard duration boundary",
        ):
            parse_verifier_authority_state_snapshot_v3(
                _external_snapshot_bytes(
                    authority_id=self.authority_id,
                    valid_from="2026-08-27T10:00:00Z",
                    valid_until="2026-08-28T10:00:01Z",
                )
            )

    def test_snapshot_requires_exact_sorted_terminal_lifecycles(self) -> None:
        decoded = json.loads(self.snapshot_bytes)

        duplicate = dict(decoded)
        duplicate["approval_lifecycles"] = [
            *decoded["approval_lifecycles"],
            *decoded["approval_lifecycles"],
        ]
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "duplicates"):
            parse_verifier_authority_state_snapshot_v3(_redigest_snapshot(duplicate))

        enabled_mismatch = dict(decoded)
        enabled_mismatch["enabled_approval_digests"] = []
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "exactly equal"):
            parse_verifier_authority_state_snapshot_v3(
                _redigest_snapshot(enabled_mismatch)
            )

        disabled_genesis = json.loads(self.snapshot_bytes)
        disabled_genesis["approval_lifecycles"][0]["disabled_at"] = (
            "2026-08-27T10:01:00Z"
        )
        disabled_genesis["enabled_approval_digests"] = []
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "after snapshot"):
            parse_verifier_authority_state_snapshot_v3(
                _redigest_snapshot(disabled_genesis)
            )

        bad_interval = json.loads(self.snapshot_bytes)
        bad_interval["approval_lifecycles"][0]["disabled_at"] = (
            "2026-08-27T10:00:00Z"
        )
        bad_interval["enabled_approval_digests"] = []
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "enabled_at"):
            parse_verifier_authority_state_snapshot_v3(_redigest_snapshot(bad_interval))

        excessive = tuple(
            sorted(
                _digest(f"approval-{index}")
                for index in range(
                    MAX_VERIFIER_AUTHORITY_STATE_V3_DIGESTS_PER_SET + 1
                )
            )
        )
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "count"):
            parse_verifier_authority_state_snapshot_v3(
                _external_snapshot_bytes(
                    authority_id=self.authority_id,
                    enabled=excessive,
                    lifecycles=tuple(
                        {
                            "approval_digest": digest,
                            "enabled_at": "2026-08-27T10:00:00Z",
                            "disabled_at": None,
                        }
                        for digest in excessive
                    ),
                )
            )

    def test_checkpoint_authentication_and_exact_snapshot_binding_fail_closed(self) -> None:
        _, checkpoint = self._trusted()
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "authentication"):
            parse_verifier_authority_state_checkpoint_v3(
                self.checkpoint_bytes,
                authentication_key=b"wrong-key:" + b"x" * 32,
            )

        mutated_checkpoint = json.loads(self.checkpoint_bytes)
        mutated_checkpoint["sequence"] += 1
        with self.assertRaises(VerificationAuthorityStateV3Error):
            parse_verifier_authority_state_checkpoint_v3(
                canonical_json_bytes(mutated_checkpoint),
                authentication_key=self.key,
            )

        other_bytes, _ = author_verifier_authority_state_v3(
            authentication_key=self.key,
            authority_id=self.authority_id,
            issued_at="2026-08-27T09:59:00Z",
            valid_from="2026-08-27T10:00:00Z",
            valid_until="2026-08-27T11:00:00Z",
            enabled_approval_digests=(),
            trusted_revocation_digests=(),
        )
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "checkpoint"):
            verify_verifier_authority_state_v3(
                other_bytes,
                authentication_key=self.key,
                trusted_checkpoint=checkpoint,
            )

        for invalid_key in (
            b"x" * (MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES - 1),
            bytearray(b"x" * MIN_VERIFIER_AUTHORITY_STATE_V3_KEY_BYTES),
        ):
            with self.assertRaises(VerificationAuthorityStateV3Error):
                parse_verifier_authority_state_checkpoint_v3(
                    self.checkpoint_bytes,
                    authentication_key=invalid_key,  # type: ignore[arg-type]
                )

    def test_store_rejects_linked_successor_from_another_key_domain(self) -> None:
        first, _ = self._trusted()
        store = create_trusted_verifier_authority_state_store_v3(first)
        other_key = b"another-authority-state-key:" + b"z" * 40
        resigned_first, _, _ = _authenticated(self.snapshot_bytes, other_key)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV3Error,
            "authentication domain",
        ):
            create_trusted_verifier_authority_state_store_v3(resigned_first)

        successor_bytes = _external_snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:14:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            enabled=(self.approval,),
            lifecycles=(
                {
                    "approval_digest": self.approval,
                    "enabled_at": "2026-08-27T10:00:00Z",
                    "disabled_at": None,
                },
            ),
        )
        successor, _, _ = _authenticated(successor_bytes, other_key)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV3Error,
            "authentication domain",
        ):
            store.advance(successor)
        self.assertIs(store.current_state, first)

    def test_parsing_or_structural_copy_never_creates_trusted_state(self) -> None:
        inert = parse_verifier_authority_state_snapshot_v3(self.snapshot_bytes)
        self.assertEqual(inert.authority_effect, VERIFIER_AUTHORITY_STATE_V3_AUTHORITY_EFFECT)
        with self.assertRaises(TypeError):
            TrustedVerifierAuthorityStateV3(
                _factory_token=object(),
                snapshot=inert,
                checkpoint=object(),  # type: ignore[arg-type]
            )
        forged = object.__new__(TrustedVerifierAuthorityStateV3)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "not issued"):
            require_trusted_verifier_authority_state_v3(forged)

        trusted, _ = self._trusted()
        object.__setattr__(trusted, "sequence", 99)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "mutated"):
            require_trusted_verifier_authority_state_v3(trusted)

    def test_store_derives_exact_terminal_approval_history(self) -> None:
        first, _ = self._trusted()
        store = create_trusted_verifier_authority_state_store_v3(first)
        second_bytes, second_checkpoint_bytes = self._successor(
            enabled=(self.second_approval,),
            revocations=(self.revocation,),
        )
        second, _ = self._trusted(second_bytes, second_checkpoint_bytes)
        store.advance(second)

        self.assertIs(store.current_state, second)
        self.assertFalse(second.enables_approval(self.approval))
        self.assertTrue(second.enables_approval(self.second_approval))
        self.assertTrue(
            second.approval_enabled_at(self.approval, "2026-08-27T10:14:59Z")
        )
        self.assertFalse(
            second.approval_enabled_at(self.approval, "2026-08-27T10:15:00Z")
        )
        self.assertFalse(
            second.approval_enabled_at(self.second_approval, "2026-08-27T10:14:59Z")
        )
        self.assertTrue(
            second.approval_enabled_at(self.second_approval, "2026-08-27T10:15:00Z")
        )
        by_digest = {
            item.approval_digest: item for item in second.approval_lifecycles
        }
        self.assertEqual(by_digest[self.approval].disabled_at, "2026-08-27T10:15:00Z")
        self.assertEqual(
            by_digest[self.second_approval].enabled_at,
            "2026-08-27T10:15:00Z",
        )
        self.assertTrue(second.trusts_revocation(self.revocation))
        self.assertIs(require_trusted_verifier_authority_state_store_v3(store), store)

    def test_disabled_approval_is_terminal_and_requires_fresh_approval(self) -> None:
        disabled_bytes, disabled_checkpoint = self._successor(enabled=())
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "cannot be re-enabled"):
            self._successor(
                enabled=(self.approval,),
                issued_at="2026-08-27T10:29:00Z",
                valid_from="2026-08-27T10:30:00Z",
                valid_until="2026-08-27T11:30:00Z",
                predecessor=(disabled_bytes, disabled_checkpoint),
            )

        fresh_bytes, fresh_checkpoint = self._successor(
            enabled=(self.second_approval,),
            issued_at="2026-08-27T10:29:00Z",
            valid_from="2026-08-27T10:30:00Z",
            valid_until="2026-08-27T11:30:00Z",
            predecessor=(disabled_bytes, disabled_checkpoint),
        )
        fresh, _ = self._trusted(fresh_bytes, fresh_checkpoint)
        self.assertTrue(fresh.enables_approval(self.second_approval))
        self.assertFalse(fresh.enables_approval(self.approval))

    def test_store_rejects_bad_lineage_and_rewritten_lifecycle_history(self) -> None:
        first, _ = self._trusted()
        open_lifecycle = (
            {
                "approval_digest": self.approval,
                "enabled_at": "2026-08-27T10:00:00Z",
                "disabled_at": None,
            },
        )
        variants = (
            (
                "external authority domain",
                _external_snapshot_bytes(
                    authority_id=sha256_digest(b"other-domain").removeprefix("sha256:"),
                    sequence=1,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:14:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    enabled=(self.approval,),
                    lifecycles=open_lifecycle,
                ),
            ),
            (
                "advance exactly one",
                _external_snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=2,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:14:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    enabled=(self.approval,),
                    lifecycles=open_lifecycle,
                ),
            ),
            (
                "exact predecessor",
                _external_snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=1,
                    previous_snapshot_digest=_digest("wrong-predecessor"),
                    issued_at="2026-08-27T10:14:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    enabled=(self.approval,),
                    lifecycles=open_lifecycle,
                ),
            ),
            (
                "terminal approval lifecycles",
                _external_snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=1,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:14:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    enabled=(self.approval,),
                    lifecycles=(
                        {
                            "approval_digest": self.approval,
                            "enabled_at": "2026-08-27T10:15:00Z",
                            "disabled_at": None,
                        },
                    ),
                ),
            ),
        )
        for message, payload in variants:
            with self.subTest(message=message):
                candidate, _, _ = _authenticated(payload, self.key)
                store = create_trusted_verifier_authority_state_store_v3(first)
                with self.assertRaisesRegex(VerificationAuthorityStateV3Error, message):
                    store.advance(candidate)

        store = create_trusted_verifier_authority_state_store_v3(first)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "advance"):
            store.advance(first)

    def test_store_keeps_trusted_revocations_cumulative(self) -> None:
        first_bytes, first_checkpoint_bytes = author_verifier_authority_state_v3(
            authentication_key=self.key,
            authority_id=self.authority_id,
            issued_at="2026-08-27T09:59:00Z",
            valid_from="2026-08-27T10:00:00Z",
            valid_until="2026-08-27T11:00:00Z",
            enabled_approval_digests=(self.approval,),
            trusted_revocation_digests=(self.revocation,),
        )
        first, _ = self._trusted(first_bytes, first_checkpoint_bytes)
        store = create_trusted_verifier_authority_state_store_v3(first)
        successor = _external_snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:14:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            enabled=(self.approval,),
            lifecycles=(
                {
                    "approval_digest": self.approval,
                    "enabled_at": "2026-08-27T10:00:00Z",
                    "disabled_at": None,
                },
            ),
            revocations=(),
        )
        second, _, _ = _authenticated(successor, self.key)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV3Error,
            "removes cumulative trusted revocations",
        ):
            store.advance(second)

    def test_live_lease_uses_internal_non_regressing_utc(self) -> None:
        trusted, _ = self._trusted()
        store = create_trusted_verifier_authority_state_store_v3(trusted)
        first_time = datetime(2026, 8, 27, 10, 30, tzinfo=timezone.utc)
        regressed_time = datetime(2026, 8, 27, 10, 29, 59, tzinfo=timezone.utc)
        with mock.patch.object(
            authority_state,
            "_utc_now",
            side_effect=(first_time, regressed_time),
        ):
            observed_state, timestamp = store.observe_current_live_state()
            self.assertIs(observed_state, trusted)
            self.assertEqual(timestamp, "2026-08-27T10:30:00Z")
            with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "clock regressed"):
                store.observe_current_live_state()

        expired_store = create_trusted_verifier_authority_state_store_v3(trusted)
        with mock.patch.object(
            authority_state,
            "_utc_now",
            return_value=datetime(2026, 8, 27, 11, 0, tzinfo=timezone.utc),
        ):
            with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "outside its live lease"):
                expired_store.observe_current_live_state()

    def test_live_observation_linearizes_state_and_clock_before_advance(self) -> None:
        first, _ = self._trusted()
        second_bytes, second_checkpoint_bytes = self._successor(enabled=())
        second, _ = self._trusted(second_bytes, second_checkpoint_bytes)
        store = create_trusted_verifier_authority_state_store_v3(first)

        clock_entered = threading.Event()
        release_clock = threading.Event()
        advance_started = threading.Event()
        advance_finished = threading.Event()
        observation: list[tuple[TrustedVerifierAuthorityStateV3, str]] = []
        failures: list[BaseException] = []

        def controlled_clock() -> datetime:
            clock_entered.set()
            if not release_clock.wait(2):
                raise AssertionError("test did not release the controlled clock")
            return datetime(2026, 8, 27, 10, 30, tzinfo=timezone.utc)

        def observe() -> None:
            try:
                observation.append(store.observe_current_live_state())
            except BaseException as exc:  # pragma: no cover - asserted below
                failures.append(exc)

        def advance() -> None:
            advance_started.set()
            try:
                store.advance(second)
            except BaseException as exc:  # pragma: no cover - asserted below
                failures.append(exc)
            finally:
                advance_finished.set()

        with mock.patch.object(authority_state, "_utc_now", controlled_clock):
            observer = threading.Thread(target=observe)
            observer.start()
            self.assertTrue(clock_entered.wait(1))
            advancer = threading.Thread(target=advance)
            advancer.start()
            self.assertTrue(advance_started.wait(1))
            self.assertFalse(advance_finished.wait(0.1))
            release_clock.set()
            observer.join(2)
            advancer.join(2)

        self.assertEqual(failures, [])
        self.assertEqual(observation, [(first, "2026-08-27T10:30:00Z")])
        self.assertIs(store.current_state, second)

    def test_state_and_store_identity_mutation_is_detected(self) -> None:
        first, _ = self._trusted()
        object.__setattr__(
            first.approval_lifecycles[0],
            "enabled_at",
            "2026-08-27T10:00:01Z",
        )
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "mutated"):
            require_trusted_verifier_authority_state_v3(first)

        clean, _ = self._trusted()
        store = create_trusted_verifier_authority_state_store_v3(clean)
        forged = object.__new__(TrustedVerifierAuthorityStateStoreV3)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "not issued"):
            require_trusted_verifier_authority_state_store_v3(forged)

        object.__setattr__(store, "_authority_id", "f" * 64)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "mutated"):
            require_trusted_verifier_authority_state_store_v3(store)

    def test_authentication_does_not_falsely_claim_checkpoint_freshness(self) -> None:
        old, old_checkpoint = self._trusted()
        new_bytes, new_checkpoint_bytes = self._successor(
            enabled=(),
            revocations=(self.revocation,),
        )
        new, _ = self._trusted(new_bytes, new_checkpoint_bytes)

        reverified_old = verify_verifier_authority_state_v3(
            self.snapshot_bytes,
            authentication_key=self.key,
            trusted_checkpoint=old_checkpoint,
        )
        self.assertEqual(reverified_old.snapshot_digest, old.snapshot_digest)

        store = create_trusted_verifier_authority_state_store_v3(old)
        store.advance(new)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "advance"):
            store.advance(reverified_old)
        with self.assertRaisesRegex(VerificationAuthorityStateV3Error, "stale or divergent"):
            create_trusted_verifier_authority_state_store_v3(reverified_old)


if __name__ == "__main__":
    unittest.main()
