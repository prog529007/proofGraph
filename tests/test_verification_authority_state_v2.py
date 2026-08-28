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
    MAX_VERIFIER_AUTHORITY_STATE_V2_BYTES,
    MAX_VERIFIER_AUTHORITY_STATE_V2_DIGESTS_PER_SET,
    MIN_VERIFIER_AUTHORITY_STATE_V2_KEY_BYTES,
    TrustedVerifierAuthorityStateStoreV2,
    TrustedVerifierAuthorityStateV2,
    VERIFIER_AUTHORITY_STATE_V2_AUTHENTICATION_ALGORITHM,
    VERIFIER_AUTHORITY_STATE_V2_AUTHORITY_EFFECT,
    VERIFIER_AUTHORITY_STATE_V2_CHECKPOINT_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V2_FORMAT_PROFILE,
    VERIFIER_AUTHORITY_STATE_V2_RECORD_TYPE,
    VERIFIER_AUTHORITY_STATE_V2_ROLLBACK_REQUIREMENT,
    VERIFIER_AUTHORITY_STATE_V2_SEMANTICS,
    VerificationAuthorityStateV2Error,
    VerifierAuthorityStateCheckpointV2,
    create_trusted_verifier_authority_state_store_v2,
    parse_verifier_authority_state_checkpoint_v2,
    parse_verifier_authority_state_snapshot_v2,
    require_trusted_verifier_authority_state_store_v2,
    require_trusted_verifier_authority_state_v2,
    serialize_verifier_authority_state_checkpoint_v2,
    serialize_verifier_authority_state_snapshot_v2,
    verify_verifier_authority_state_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _digests(*labels: str) -> tuple[str, ...]:
    return tuple(sorted(_digest(label) for label in labels))


def _snapshot_bytes(
    *,
    authority_id: str,
    sequence: int = 0,
    previous_snapshot_digest: str | None = None,
    issued_at: str = "2026-08-27T10:00:00Z",
    valid_from: str = "2026-08-27T10:00:00Z",
    valid_until: str = "2026-08-27T11:00:00Z",
    approvals: tuple[str, ...] = (),
    enabled: tuple[str, ...] = (),
    ever_enabled: tuple[str, ...] = (),
    revocations: tuple[str, ...] = (),
    **overrides,
) -> bytes:
    identity = {
        "schema_version": 1,
        "record_type": VERIFIER_AUTHORITY_STATE_V2_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V2_FORMAT_PROFILE,
        "authority_id": authority_id,
        "sequence": sequence,
        "previous_snapshot_digest": previous_snapshot_digest,
        "issued_at": issued_at,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "state_semantics": VERIFIER_AUTHORITY_STATE_V2_SEMANTICS,
        "complete": True,
        "trusted_approval_digests": list(approvals),
        "enabled_activation_digests": list(enabled),
        "ever_enabled_activation_digests": list(ever_enabled),
        "trusted_revocation_digests": list(revocations),
        "authority_effect": VERIFIER_AUTHORITY_STATE_V2_AUTHORITY_EFFECT,
    }
    identity.update(overrides)
    return canonical_json_bytes(
        {
            **identity,
            "snapshot_digest": sha256_digest(canonical_json_bytes(identity)),
        }
    )


def _authenticated(
    snapshot_bytes: bytes, key: bytes
) -> tuple[
    TrustedVerifierAuthorityStateV2,
    VerifierAuthorityStateCheckpointV2,
    bytes,
]:
    inert = parse_verifier_authority_state_snapshot_v2(snapshot_bytes)
    # Model the separate external checkpoint writer.  The production module
    # intentionally exposes verification, not a checkpoint-signing API.
    identity = {
        "schema_version": 1,
        "record_type": VERIFIER_AUTHORITY_STATE_V2_CHECKPOINT_RECORD_TYPE,
        "format_profile": VERIFIER_AUTHORITY_STATE_V2_FORMAT_PROFILE,
        "authority_id": inert.authority_id,
        "sequence": inert.sequence,
        "snapshot_digest": inert.snapshot_digest,
        "authentication_algorithm": (
            VERIFIER_AUTHORITY_STATE_V2_AUTHENTICATION_ALGORITHM
        ),
        "rollback_requirement": VERIFIER_AUTHORITY_STATE_V2_ROLLBACK_REQUIREMENT,
        "external_retention_required": True,
    }
    checkpoint_digest = sha256_digest(canonical_json_bytes(identity))
    authenticated = {**identity, "checkpoint_digest": checkpoint_digest}
    derived_key = hmac.new(
        key,
        b"proofgraph.verifier-authority-state-checkpoint-key/2\x00"
        + inert.authority_id.encode("ascii"),
        hashlib.sha256,
    ).digest()
    tag = "hmac-sha256:" + hmac.new(
        derived_key,
        b"proofgraph.verifier-authority-state-checkpoint/2\x00"
        + canonical_json_bytes(authenticated),
        hashlib.sha256,
    ).hexdigest()
    checkpoint_bytes = canonical_json_bytes(
        {**authenticated, "authentication_tag": tag}
    )
    parsed_checkpoint = parse_verifier_authority_state_checkpoint_v2(
        checkpoint_bytes,
        authentication_key=key,
    )
    trusted = verify_verifier_authority_state_v2(
        snapshot_bytes,
        authentication_key=key,
        trusted_checkpoint=parsed_checkpoint,
    )
    return trusted, parsed_checkpoint, checkpoint_bytes


class VerifierAuthorityStateV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = b"authority-state-test-key:" + b"k" * 40
        self.authority_id = sha256_digest(
            f"authority-domain:{self.id()}".encode("utf-8")
        ).removeprefix("sha256:")
        self.approval = _digest("approval-a")
        self.activation = _digest("activation-a")
        self.revocation = _digest("revocation-a")
        self.snapshot_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            approvals=(self.approval,),
            enabled=(self.activation,),
            ever_enabled=(self.activation,),
        )

    def test_exact_snapshot_checkpoint_and_process_seal_round_trip(self) -> None:
        inert = parse_verifier_authority_state_snapshot_v2(self.snapshot_bytes)
        self.assertEqual(
            serialize_verifier_authority_state_snapshot_v2(inert),
            self.snapshot_bytes,
        )
        trusted, checkpoint, checkpoint_bytes = _authenticated(
            self.snapshot_bytes, self.key
        )
        self.assertIs(require_trusted_verifier_authority_state_v2(trusted), trusted)
        self.assertEqual(checkpoint.sequence, trusted.sequence)
        self.assertEqual(checkpoint.snapshot_digest, trusted.snapshot_digest)
        self.assertEqual(
            serialize_verifier_authority_state_checkpoint_v2(
                checkpoint, authentication_key=self.key
            ),
            checkpoint_bytes,
        )
        self.assertTrue(trusted.trusts_approval(self.approval))
        self.assertTrue(trusted.enables_activation(self.activation))
        self.assertTrue(trusted.historically_enabled_activation(self.activation))
        self.assertFalse(trusted.trusts_revocation(self.revocation))
        self.assertEqual(trusted.state_semantics, "complete-replacement")
        self.assertTrue(trusted.complete)
        self.assertNotIn(self.key.decode("ascii"), repr(checkpoint))
        self.assertNotIn(self.key.decode("ascii"), repr(trusted))

    def test_snapshot_parser_rejects_noncanonical_ambiguous_and_incomplete_state(self) -> None:
        decoded = json.loads(self.snapshot_bytes)
        attacks = [
            b" " + self.snapshot_bytes,
            self.snapshot_bytes + b"\n",
            b'{"schema_version":1,' + self.snapshot_bytes.removeprefix(b"{"),
            b"[" * 12 + b"0" + b"]" * 12,
            b"x" * (MAX_VERIFIER_AUTHORITY_STATE_V2_BYTES + 1),
        ]
        for attack in attacks:
            with self.subTest(attack=attack[:80]):
                with self.assertRaises(VerificationAuthorityStateV2Error):
                    parse_verifier_authority_state_snapshot_v2(attack)

        for field, value in (
            ("complete", False),
            ("state_semantics", "delta"),
            ("sequence", 1.0),
        ):
            with self.subTest(field=field):
                identity = dict(decoded)
                identity.pop("snapshot_digest")
                identity[field] = value
                payload = canonical_json_bytes(
                    {
                        **identity,
                        "snapshot_digest": sha256_digest(
                            canonical_json_bytes(identity)
                        ),
                    }
                )
                with self.assertRaises(VerificationAuthorityStateV2Error):
                    parse_verifier_authority_state_snapshot_v2(payload)

        unknown = dict(decoded)
        unknown["records_are_trusted"] = True
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "unknown"):
            parse_verifier_authority_state_snapshot_v2(canonical_json_bytes(unknown))

        tampered = dict(decoded)
        tampered["trusted_revocation_digests"] = [self.revocation]
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "digest"):
            parse_verifier_authority_state_snapshot_v2(canonical_json_bytes(tampered))

    def test_snapshot_requires_sorted_bounded_sets_and_enabled_subset_of_history(self) -> None:
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "sorted"):
            parse_verifier_authority_state_snapshot_v2(
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    approvals=(self.approval, self.approval),
                )
            )
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "ever-enabled"):
            parse_verifier_authority_state_snapshot_v2(
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    enabled=(self.activation,),
                    ever_enabled=(),
                )
            )

        excessive = tuple(
            sorted(
                _digest(f"approval-{index}")
                for index in range(
                    MAX_VERIFIER_AUTHORITY_STATE_V2_DIGESTS_PER_SET + 1
                )
            )
        )
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "count"):
            parse_verifier_authority_state_snapshot_v2(
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    approvals=excessive,
                )
            )

    def test_checkpoint_authentication_and_exact_snapshot_binding_fail_closed(self) -> None:
        _, checkpoint, checkpoint_bytes = _authenticated(
            self.snapshot_bytes, self.key
        )
        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error, "authentication"
        ):
            parse_verifier_authority_state_checkpoint_v2(
                checkpoint_bytes,
                authentication_key=b"wrong-key:" + b"x" * 32,
            )

        mutated_checkpoint = json.loads(checkpoint_bytes)
        mutated_checkpoint["sequence"] += 1
        with self.assertRaises(VerificationAuthorityStateV2Error):
            parse_verifier_authority_state_checkpoint_v2(
                canonical_json_bytes(mutated_checkpoint),
                authentication_key=self.key,
            )

        other_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
        )
        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error, "trusted checkpoint"
        ):
            verify_verifier_authority_state_v2(
                other_bytes,
                authentication_key=self.key,
                trusted_checkpoint=checkpoint,
            )

        for invalid_key in (
            b"x" * (MIN_VERIFIER_AUTHORITY_STATE_V2_KEY_BYTES - 1),
            bytearray(b"x" * MIN_VERIFIER_AUTHORITY_STATE_V2_KEY_BYTES),
        ):
            with self.assertRaises(VerificationAuthorityStateV2Error):
                parse_verifier_authority_state_checkpoint_v2(
                    checkpoint_bytes,
                    authentication_key=invalid_key,  # type: ignore[arg-type]
                )

    def test_parsing_or_structural_copy_never_creates_trusted_state(self) -> None:
        inert = parse_verifier_authority_state_snapshot_v2(self.snapshot_bytes)
        self.assertEqual(inert.authority_effect, VERIFIER_AUTHORITY_STATE_V2_AUTHORITY_EFFECT)
        with self.assertRaises(TypeError):
            TrustedVerifierAuthorityStateV2(
                _factory_token=object(),
                snapshot=inert,
                checkpoint=object(),  # type: ignore[arg-type]
            )
        forged = object.__new__(TrustedVerifierAuthorityStateV2)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error, "not issued"
        ):
            require_trusted_verifier_authority_state_v2(forged)

        trusted, _, _ = _authenticated(self.snapshot_bytes, self.key)
        object.__setattr__(trusted, "sequence", 99)
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "mutated"):
            require_trusted_verifier_authority_state_v2(trusted)

    def test_store_advances_complete_state_and_keeps_historical_activation(self) -> None:
        first, _, _ = _authenticated(self.snapshot_bytes, self.key)
        store = create_trusted_verifier_authority_state_store_v2(first)
        second_activation = _digest("activation-b")
        second_approval = _digest("approval-b")
        second_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:15:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            approvals=tuple(sorted((self.approval, second_approval))),
            enabled=(second_activation,),
            ever_enabled=tuple(sorted((self.activation, second_activation))),
            revocations=(self.revocation,),
        )
        second, _, _ = _authenticated(second_bytes, self.key)
        store.advance(second)
        current = store.current_state
        self.assertIs(current, second)
        self.assertFalse(current.enables_activation(self.activation))
        self.assertTrue(current.historically_enabled_activation(self.activation))
        self.assertTrue(current.enables_activation(second_activation))
        self.assertTrue(current.trusts_approval(self.approval))
        self.assertTrue(current.trusts_revocation(self.revocation))
        self.assertIs(
            require_trusted_verifier_authority_state_store_v2(store), store
        )

    def test_store_rejects_rollback_gaps_wrong_predecessor_and_cumulative_removal(self) -> None:
        first, _, _ = _authenticated(self.snapshot_bytes, self.key)

        variants = (
            (
                "external authority domain",
                _snapshot_bytes(
                    authority_id=sha256_digest(b"other-domain").removeprefix(
                        "sha256:"
                    ),
                    sequence=1,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:15:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    approvals=(self.approval,),
                    enabled=(self.activation,),
                    ever_enabled=(self.activation,),
                ),
            ),
            (
                "advance exactly one",
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=2,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:15:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    approvals=(self.approval,),
                    enabled=(self.activation,),
                    ever_enabled=(self.activation,),
                ),
            ),
            (
                "exact predecessor",
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=1,
                    previous_snapshot_digest=_digest("wrong-predecessor"),
                    issued_at="2026-08-27T10:15:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    approvals=(self.approval,),
                    enabled=(self.activation,),
                    ever_enabled=(self.activation,),
                ),
            ),
            (
                "removes cumulative trusted approvals",
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=1,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:15:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    approvals=(),
                    enabled=(self.activation,),
                    ever_enabled=(self.activation,),
                ),
            ),
            (
                "removes cumulative historically enabled activations",
                _snapshot_bytes(
                    authority_id=self.authority_id,
                    sequence=1,
                    previous_snapshot_digest=first.snapshot_digest,
                    issued_at="2026-08-27T10:15:00Z",
                    valid_from="2026-08-27T10:15:00Z",
                    valid_until="2026-08-27T11:15:00Z",
                    approvals=(self.approval,),
                    enabled=(),
                    ever_enabled=(),
                ),
            ),
        )
        for message, payload in variants:
            with self.subTest(message=message):
                candidate, _, _ = _authenticated(payload, self.key)
                store = create_trusted_verifier_authority_state_store_v2(first)
                with self.assertRaisesRegex(
                    VerificationAuthorityStateV2Error, message
                ):
                    store.advance(candidate)

        store = create_trusted_verifier_authority_state_store_v2(first)
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "advance"):
            store.advance(first)

    def test_store_keeps_trusted_revocations_cumulative(self) -> None:
        first, _, _ = _authenticated(self.snapshot_bytes, self.key)
        second_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:15:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
            revocations=(self.revocation,),
        )
        second, _, _ = _authenticated(second_bytes, self.key)
        third_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=2,
            previous_snapshot_digest=second.snapshot_digest,
            issued_at="2026-08-27T10:30:00Z",
            valid_from="2026-08-27T10:30:00Z",
            valid_until="2026-08-27T11:30:00Z",
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
            revocations=(),
        )
        third, _, _ = _authenticated(third_bytes, self.key)
        store = create_trusted_verifier_authority_state_store_v2(first)
        store.advance(second)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error,
            "removes cumulative trusted revocations",
        ):
            store.advance(third)

    def test_live_lease_uses_internal_non_regressing_utc(self) -> None:
        trusted, _, _ = _authenticated(self.snapshot_bytes, self.key)
        store = create_trusted_verifier_authority_state_store_v2(trusted)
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
            with self.assertRaisesRegex(
                VerificationAuthorityStateV2Error, "clock regressed"
            ):
                store.observe_current_live_state()

        expired, _, _ = _authenticated(self.snapshot_bytes, self.key)
        expired_store = create_trusted_verifier_authority_state_store_v2(expired)
        with mock.patch.object(
            authority_state,
            "_utc_now",
            return_value=datetime(2026, 8, 27, 11, 0, tzinfo=timezone.utc),
        ):
            with self.assertRaisesRegex(
                VerificationAuthorityStateV2Error, "outside its live lease"
            ):
                expired_store.observe_current_live_state()

        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error, "duration boundary"
        ):
            parse_verifier_authority_state_snapshot_v2(
                _snapshot_bytes(
                    authority_id=sha256_digest(
                        f"long-lease:{self.id()}".encode("utf-8")
                    ).removeprefix("sha256:"),
                    valid_until="2026-08-28T10:00:01Z",
                )
            )

    def test_live_observation_linearizes_state_and_clock_before_advance(self) -> None:
        first, _, _ = _authenticated(self.snapshot_bytes, self.key)
        second_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:15:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
        )
        second, _, _ = _authenticated(second_bytes, self.key)
        store = create_trusted_verifier_authority_state_store_v2(first)

        clock_entered = threading.Event()
        release_clock = threading.Event()
        advance_started = threading.Event()
        advance_finished = threading.Event()
        observation: list[tuple[TrustedVerifierAuthorityStateV2, str]] = []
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
            # The observer owns the store lock while sampling the clock, so an
            # authority advance cannot complete between the time and state
            # portions of the observation.
            self.assertFalse(advance_finished.wait(0.1))
            release_clock.set()
            observer.join(2)
            advancer.join(2)

        self.assertFalse(observer.is_alive())
        self.assertFalse(advancer.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(observation), 1)
        self.assertIs(observation[0][0], first)
        self.assertEqual(observation[0][1], "2026-08-27T10:30:00Z")
        self.assertIs(store.current_state, second)

    def test_store_identity_mutation_is_detected(self) -> None:
        first, _, _ = _authenticated(self.snapshot_bytes, self.key)
        store = create_trusted_verifier_authority_state_store_v2(first)
        forged = object.__new__(TrustedVerifierAuthorityStateStoreV2)
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "not issued"):
            require_trusted_verifier_authority_state_store_v2(forged)

        other_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=first.snapshot_digest,
            issued_at="2026-08-27T10:15:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
        )
        other, _, _ = _authenticated(other_bytes, self.key)
        object.__setattr__(store, "_current", other)
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "mutated"):
            require_trusted_verifier_authority_state_store_v2(store)

    def test_authentication_does_not_falsely_claim_checkpoint_freshness(self) -> None:
        old, old_checkpoint, _ = _authenticated(self.snapshot_bytes, self.key)
        new_bytes = _snapshot_bytes(
            authority_id=self.authority_id,
            sequence=1,
            previous_snapshot_digest=old.snapshot_digest,
            issued_at="2026-08-27T10:15:00Z",
            valid_from="2026-08-27T10:15:00Z",
            valid_until="2026-08-27T11:15:00Z",
            approvals=(self.approval,),
            enabled=(),
            ever_enabled=(self.activation,),
            revocations=(self.revocation,),
        )
        new, _, _ = _authenticated(new_bytes, self.key)

        # Old bytes plus their old authentic checkpoint still authenticate in
        # isolation.  Independent retention of the newest checkpoint is what
        # makes such rollback detectable across restart.
        reverified_old = verify_verifier_authority_state_v2(
            self.snapshot_bytes,
            authentication_key=self.key,
            trusted_checkpoint=old_checkpoint,
        )
        self.assertEqual(reverified_old.snapshot_digest, old.snapshot_digest)

        store = create_trusted_verifier_authority_state_store_v2(old)
        store.advance(new)
        with self.assertRaisesRegex(VerificationAuthorityStateV2Error, "advance"):
            store.advance(reverified_old)
        with self.assertRaisesRegex(
            VerificationAuthorityStateV2Error, "stale or divergent"
        ):
            create_trusted_verifier_authority_state_store_v2(reverified_old)


if __name__ == "__main__":
    unittest.main()
