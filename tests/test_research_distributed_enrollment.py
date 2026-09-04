from __future__ import annotations

from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.research import NO_AUTHORITY
from proofgraph_research.distributed_control import ControlWorkerCapability
from proofgraph_research.distributed_enrollment import (
    ENROLLMENT_AUTHORITY,
    DistributedEnrollmentCertificateError,
    DistributedEnrollmentConflict,
    DistributedEnrollmentError,
    DistributedEnrollmentReplayRejected,
    DistributedEnrollmentUnauthorized,
    DistributedWorkerEnrollmentInvitation,
    DistributedWorkerEnrollmentReceipt,
    DistributedWorkerEnrollmentRequest,
    IssuedWorkerCertificate,
    SQLiteDistributedEnrollmentRegistry,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _Clock:
    def __init__(self, milliseconds: int = 10_000) -> None:
        self.milliseconds = milliseconds

    def __call__(self) -> int:
        return self.milliseconds * 1_000_000


class _Issuer:
    def __init__(self, clock: _Clock) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        self.calls: list[tuple[DistributedWorkerEnrollmentRequest, bytes]] = []

    def issue_worker_certificate(
        self,
        *,
        request: DistributedWorkerEnrollmentRequest,
        certificate_signing_request_der: bytes,
    ) -> IssuedWorkerCertificate:
        with self._lock:
            self.calls.append((request, certificate_signing_request_der))
        identity_hex = request.request_digest.removeprefix("sha256:")
        return IssuedWorkerCertificate(
            certificate_der=(
                b"\x30\x82public-certificate:" + identity_hex.encode("ascii")
            ),
            subject_public_key_digest=request.subject_public_key_digest,
            serial_number=identity_hex[:32],
            not_before_unix_ms=self.clock.milliseconds - 1_000,
            not_after_unix_ms=self.clock.milliseconds + 60_000,
        )


class _SubstitutingIssuer(_Issuer):
    def issue_worker_certificate(
        self,
        *,
        request: DistributedWorkerEnrollmentRequest,
        certificate_signing_request_der: bytes,
    ) -> IssuedWorkerCertificate:
        issued = super().issue_worker_certificate(
            request=request,
            certificate_signing_request_der=certificate_signing_request_der,
        )
        return replace(issued, subject_public_key_digest=digest("attacker-key"))


class _AdvancingIssuer(_Issuer):
    def __init__(self, clock: _Clock, *, advance_to_ms: int) -> None:
        super().__init__(clock)
        self.advance_to_ms = advance_to_ms

    def issue_worker_certificate(
        self,
        *,
        request: DistributedWorkerEnrollmentRequest,
        certificate_signing_request_der: bytes,
    ) -> IssuedWorkerCertificate:
        issued = super().issue_worker_certificate(
            request=request,
            certificate_signing_request_der=certificate_signing_request_der,
        )
        self.clock.milliseconds = self.advance_to_ms
        return issued


class DistributedEnrollmentTests(unittest.TestCase):
    INVITATION_SECRET = "I" * 64
    OTHER_SECRET = "J" * 64
    CSR = b"\x30\x82public-csr-for-host-a"

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = self.root / "enrollment.sqlite3"
        self.clock = _Clock()
        self.issuer = _Issuer(self.clock)
        self.registries: list[SQLiteDistributedEnrollmentRegistry] = []
        self.capability = ControlWorkerCapability(
            worker_identity_digest=digest("worker-v1"),
            checker_identity_digest=digest("checker-v1"),
        )
        self.other_capability = ControlWorkerCapability(
            worker_identity_digest=digest("worker-v2"),
            checker_identity_digest=digest("checker-v2"),
        )
        self.invitation = self._invitation()
        self.registry = self._registry()
        self.assertTrue(self.registry.register_invitation(self.invitation))

    def tearDown(self) -> None:
        for registry in reversed(self.registries):
            registry.close()

    def _registry(
        self,
        *,
        issuer: _Issuer | None = None,
    ) -> SQLiteDistributedEnrollmentRegistry:
        registry = SQLiteDistributedEnrollmentRegistry(
            self.database,
            certificate_issuer=self.issuer if issuer is None else issuer,
            clock_ns=self.clock,
            busy_timeout_ms=10_000,
        )
        self.registries.append(registry)
        return registry

    def _invitation(
        self,
        *,
        invitation_id: str = "invite-host-a",
        secret: str | None = None,
        worker_principal_id: str = "worker-a",
        host_id: str = "host-a",
        issued_at_unix_ms: int = 10_000,
        expires_at_unix_ms: int = 20_000,
    ) -> DistributedWorkerEnrollmentInvitation:
        return DistributedWorkerEnrollmentInvitation.bind(
            coordinator_id="coordinator-a",
            invitation_id=invitation_id,
            issuer_principal_id="operator-a",
            worker_principal_id=worker_principal_id,
            host_id=host_id,
            bootstrap_manifest_digest=digest("bootstrap-a"),
            capability_ceiling=(self.capability,),
            invitation_secret=(
                self.INVITATION_SECRET if secret is None else secret
            ),
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        )

    def _request(
        self,
        invitation: DistributedWorkerEnrollmentInvitation | None = None,
        *,
        csr: bytes | None = None,
        subject_public_key_digest: str | None = None,
        idempotency_key: str = "enroll-host-a",
        coordinator_id: str | None = None,
        invitation_id: str | None = None,
        invitation_digest: str | None = None,
        worker_principal_id: str | None = None,
        host_id: str | None = None,
        bootstrap_manifest_digest: str | None = None,
        requested_capabilities: tuple[ControlWorkerCapability, ...] | None = None,
        issued_at_unix_ms: int = 10_000,
        expires_at_unix_ms: int = 11_000,
    ) -> DistributedWorkerEnrollmentRequest:
        bound = self.invitation if invitation is None else invitation
        csr_bytes = self.CSR if csr is None else csr
        return DistributedWorkerEnrollmentRequest.bind(
            coordinator_id=(
                bound.coordinator_id if coordinator_id is None else coordinator_id
            ),
            invitation_id=(
                bound.invitation_id if invitation_id is None else invitation_id
            ),
            invitation_digest=(
                bound.invitation_digest
                if invitation_digest is None
                else invitation_digest
            ),
            worker_principal_id=(
                bound.worker_principal_id
                if worker_principal_id is None
                else worker_principal_id
            ),
            host_id=bound.host_id if host_id is None else host_id,
            bootstrap_manifest_digest=(
                bound.bootstrap_manifest_digest
                if bootstrap_manifest_digest is None
                else bootstrap_manifest_digest
            ),
            requested_capabilities=(
                (self.capability,)
                if requested_capabilities is None
                else requested_capabilities
            ),
            certificate_signing_request_der=csr_bytes,
            subject_public_key_digest=(
                digest("host-a-public-key")
                if subject_public_key_digest is None
                else subject_public_key_digest
            ),
            idempotency_key=idempotency_key,
            issued_at_unix_ms=issued_at_unix_ms,
            expires_at_unix_ms=expires_at_unix_ms,
        )

    def _enroll(
        self,
        request: DistributedWorkerEnrollmentRequest | None = None,
        *,
        registry: SQLiteDistributedEnrollmentRegistry | None = None,
        secret: str | None = None,
        csr: bytes | None = None,
    ):
        return (self.registry if registry is None else registry).enroll(
            self._request() if request is None else request,
            invitation_secret=(self.INVITATION_SECRET if secret is None else secret),
            certificate_signing_request_der=self.CSR if csr is None else csr,
        )

    def test_canonical_authority_inert_records_and_control_projection(self) -> None:
        request = self._request()
        application = self._enroll(request)
        receipt = application.receipt

        self.assertEqual(
            DistributedWorkerEnrollmentInvitation.from_bytes(
                self.invitation.to_bytes()
            ),
            self.invitation,
        )
        self.assertEqual(
            DistributedWorkerEnrollmentRequest.from_bytes(request.to_bytes()),
            request,
        )
        self.assertEqual(
            DistributedWorkerEnrollmentReceipt.from_bytes(receipt.to_bytes()),
            receipt,
        )
        for record in (self.invitation, request, receipt):
            self.assertEqual(record.authority, ENROLLMENT_AUTHORITY)
            self.assertEqual(record.authority_effect, NO_AUTHORITY)
            self.assertFalse(record.closure_created)
            self.assertFalse(record.authoritative_status_created)
            self.assertTrue(record.operational_only)
            with self.assertRaises(SchemaValidationError):
                replace(record, authority_effect="mathematical_authority")

        with self.assertRaises(DistributedEnrollmentError):
            DistributedWorkerEnrollmentRequest.from_bytes(
                request.to_bytes().replace(b'"type":', b'"type" :', 1)
            )
        with self.assertRaises(SchemaValidationError):
            DistributedWorkerEnrollmentInvitation.from_dict(
                {**self.invitation.to_dict(), "private_key": "forbidden"}
            )

        join = receipt.control_join_command
        self.assertEqual(join.principal_id, "worker-a")
        self.assertEqual(
            join.client_certificate_digest,
            receipt.client_certificate_digest,
        )
        self.assertEqual(join.enrollment_digest, receipt.control_enrollment_digest)
        self.assertEqual(self.registry.check_integrity(), 1)

    def test_expiry_rejection_and_exact_replay_after_expiry(self) -> None:
        expired_request = self._request(expires_at_unix_ms=10_001)
        self.clock.milliseconds = 10_002
        with self.assertRaisesRegex(
            DistributedEnrollmentReplayRejected,
            "request has expired",
        ):
            self._enroll(expired_request)
        self.assertEqual(self.issuer.calls, [])

        request = self._request(
            issued_at_unix_ms=10_002,
            expires_at_unix_ms=10_500,
        )
        first = self._enroll(request)
        self.clock.milliseconds = 30_000
        replay = self._enroll(request)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.receipt, first.receipt)
        self.assertEqual(replay.certificate_der, first.certificate_der)
        self.assertEqual(len(self.issuer.calls), 1)

        second_invitation = self._invitation(
            invitation_id="invite-expiring-host",
            secret=self.OTHER_SECRET,
            worker_principal_id="worker-expiring",
            host_id="host-expiring",
            issued_at_unix_ms=30_000,
            expires_at_unix_ms=30_001,
        )
        self.assertTrue(self.registry.register_invitation(second_invitation))
        self.clock.milliseconds = 30_002
        expired_invitation_request = self._request(
            second_invitation,
            idempotency_key="enroll-expiring-host",
            worker_principal_id="worker-expiring",
            host_id="host-expiring",
            issued_at_unix_ms=30_002,
            expires_at_unix_ms=30_500,
        )
        with self.assertRaisesRegex(
            DistributedEnrollmentReplayRejected,
            "invitation has expired",
        ):
            self._enroll(
                expired_invitation_request,
                secret=self.OTHER_SECRET,
            )

    def test_issuer_cannot_cross_request_expiry_before_durable_acceptance(self) -> None:
        issuer = _AdvancingIssuer(self.clock, advance_to_ms=11_001)
        database = self.root / "delayed-issuer.sqlite3"
        registry = SQLiteDistributedEnrollmentRegistry(
            database,
            certificate_issuer=issuer,
            clock_ns=self.clock,
        )
        self.addCleanup(registry.close)
        self.assertTrue(registry.register_invitation(self.invitation))

        with self.assertRaisesRegex(
            DistributedEnrollmentReplayRejected,
            "request has expired",
        ):
            self._enroll(self._request(), registry=registry)
        self.assertEqual(len(issuer.calls), 1)
        self.assertEqual(registry.check_integrity(), 1)
        with closing(sqlite3.connect(database)) as connection:
            state = connection.execute(
                "SELECT state FROM distributed_enrollment_invitations"
            ).fetchone()[0]
        self.assertEqual(state, "available")

    def test_secret_authentication_and_all_invitation_bindings(self) -> None:
        with self.assertRaises(DistributedEnrollmentUnauthorized):
            self._enroll(secret=self.OTHER_SECRET)
        self.assertEqual(self.issuer.calls, [])

        crosswired = (
            self._request(coordinator_id="coordinator-b", idempotency_key="wrong-c"),
            self._request(
                invitation_digest=digest("another-invitation"),
                idempotency_key="wrong-i",
            ),
            self._request(worker_principal_id="worker-b", idempotency_key="wrong-p"),
            self._request(host_id="host-b", idempotency_key="wrong-h"),
            self._request(
                bootstrap_manifest_digest=digest("bootstrap-b"),
                idempotency_key="wrong-b",
            ),
            self._request(
                requested_capabilities=(self.other_capability,),
                idempotency_key="wrong-cap",
            ),
        )
        for request in crosswired:
            with self.subTest(request=request.idempotency_key):
                with self.assertRaises(DistributedEnrollmentConflict):
                    self._enroll(request)
        self.assertEqual(self.issuer.calls, [])

        application = self._enroll()
        self.assertFalse(application.replayed)

    def test_csr_and_issuer_public_key_substitution_are_rejected(self) -> None:
        request = self._request()
        with self.assertRaisesRegex(
            DistributedEnrollmentConflict,
            "signing request differs",
        ):
            self._enroll(request, csr=b"\x30\x82substituted-csr")
        self.assertEqual(self.issuer.calls, [])

        substituting = _SubstitutingIssuer(self.clock)
        separate_database = self.root / "substitution.sqlite3"
        bad_registry = SQLiteDistributedEnrollmentRegistry(
            separate_database,
            certificate_issuer=substituting,
            clock_ns=self.clock,
        )
        self.addCleanup(bad_registry.close)
        self.assertTrue(bad_registry.register_invitation(self.invitation))
        with self.assertRaisesRegex(
            DistributedEnrollmentCertificateError,
            "public key differs",
        ):
            self._enroll(request, registry=bad_registry)

        # Issuer failure rolls the transaction back; a correct implementation
        # can retry the same public request without minting a new invitation.
        bad_registry.close()
        good_issuer = _Issuer(self.clock)
        good_registry = SQLiteDistributedEnrollmentRegistry(
            separate_database,
            certificate_issuer=good_issuer,
            clock_ns=self.clock,
        )
        self.addCleanup(good_registry.close)
        application = self._enroll(request, registry=good_registry)
        self.assertFalse(application.replayed)
        self.assertEqual(len(good_issuer.calls), 1)

    def test_exact_replay_and_one_use_races_across_registry_connections(self) -> None:
        second_registry = self._registry()
        request = self._request()
        barrier = threading.Barrier(2)

        def same_request(registry: SQLiteDistributedEnrollmentRegistry):
            barrier.wait()
            return self._enroll(request, registry=registry)

        with ThreadPoolExecutor(max_workers=2) as pool:
            applications = tuple(
                pool.map(same_request, (self.registry, second_registry))
            )
        self.assertEqual(sum(not item.replayed for item in applications), 1)
        self.assertEqual(sum(item.replayed for item in applications), 1)
        self.assertEqual(applications[0].receipt, applications[1].receipt)
        self.assertEqual(len(self.issuer.calls), 1)

        changed_same_key = self._request(
            csr=b"\x30\x82different-csr",
            subject_public_key_digest=digest("different-public-key"),
        )
        with self.assertRaisesRegex(
            DistributedEnrollmentConflict,
            "idempotency key was reused",
        ):
            self._enroll(changed_same_key, csr=b"\x30\x82different-csr")

        race_secret = "R" * 64
        race_invitation = self._invitation(
            invitation_id="invite-race",
            secret=race_secret,
            worker_principal_id="worker-race",
            host_id="host-race",
        )
        self.assertTrue(self.registry.register_invitation(race_invitation))
        first_csr = b"\x30\x82race-csr-one"
        second_csr = b"\x30\x82race-csr-two"
        first_request = self._request(
            race_invitation,
            csr=first_csr,
            subject_public_key_digest=digest("race-key-one"),
            idempotency_key="race-one",
        )
        second_request = self._request(
            race_invitation,
            csr=second_csr,
            subject_public_key_digest=digest("race-key-two"),
            idempotency_key="race-two",
        )
        barrier = threading.Barrier(2)

        def competing(
            arguments: tuple[
                SQLiteDistributedEnrollmentRegistry,
                DistributedWorkerEnrollmentRequest,
                bytes,
            ],
        ):
            registry, competing_request, csr = arguments
            barrier.wait()
            try:
                return registry.enroll(
                    competing_request,
                    invitation_secret=race_secret,
                    certificate_signing_request_der=csr,
                )
            except DistributedEnrollmentConflict as exc:
                return exc

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = tuple(
                pool.map(
                    competing,
                    (
                        (self.registry, first_request, first_csr),
                        (second_registry, second_request, second_csr),
                    ),
                )
            )
        self.assertEqual(
            sum(not isinstance(item, Exception) for item in outcomes),
            1,
        )
        self.assertEqual(
            sum(isinstance(item, DistributedEnrollmentConflict) for item in outcomes),
            1,
        )
        self.assertEqual(self.registry.check_integrity(), 2)

    def test_only_secret_digest_is_persisted_or_sent_to_issuer(self) -> None:
        request = self._request()
        application = self._enroll(request)
        secret_bytes = self.INVITATION_SECRET.encode("ascii")
        self.assertNotIn(secret_bytes, self.invitation.to_bytes())
        self.assertNotIn(secret_bytes, request.to_bytes())
        self.assertNotIn(secret_bytes, application.receipt.to_bytes())
        self.assertNotIn(self.INVITATION_SECRET, repr(self.invitation))

        issued_request, issued_csr = self.issuer.calls[0]
        self.assertEqual(issued_request, request)
        self.assertEqual(issued_csr, self.CSR)
        self.assertNotIn(self.INVITATION_SECRET, repr(self.issuer.calls[0]))

        with closing(sqlite3.connect(self.database)) as connection:
            row = connection.execute(
                "SELECT invitation_secret_digest, invitation_payload, "
                "accepted_request_payload, receipt_payload, certificate_der "
                "FROM distributed_enrollment_invitations"
            ).fetchone()
        self.assertEqual(row[0], digest(self.INVITATION_SECRET))
        for retained in row[1:]:
            self.assertNotIn(secret_bytes, bytes(retained))

        for registry in self.registries:
            registry.close()
        for candidate in (
            self.database,
            Path(f"{self.database}-wal"),
            Path(f"{self.database}-shm"),
        ):
            if candidate.exists():
                self.assertNotIn(secret_bytes, candidate.read_bytes())

    def test_invitation_registration_is_exact_and_tamper_evident(self) -> None:
        self.assertFalse(self.registry.register_invitation(self.invitation))
        conflicting = self._invitation(host_id="host-b")
        with self.assertRaisesRegex(
            DistributedEnrollmentConflict,
            "invitation ID is already bound",
        ):
            self.registry.register_invitation(conflicting)

        self.registry.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE distributed_enrollment_invitations "
                "SET invitation_payload = ? WHERE invitation_id = ?",
                (b"{}", self.invitation.invitation_id),
            )
            connection.commit()
        registry = self._registry()
        with self.assertRaisesRegex(
            DistributedEnrollmentError,
            "durable enrollment invitation is invalid",
        ):
            registry.check_integrity()

    def test_consumed_invitation_replay_validates_the_retained_result(self) -> None:
        self._enroll()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE distributed_enrollment_invitations SET receipt_payload = ? "
                "WHERE invitation_id = ?",
                (b"{}", self.invitation.invitation_id),
            )
            connection.commit()

        with self.assertRaisesRegex(
            DistributedEnrollmentError,
            "durable enrollment result is invalid",
        ):
            self.registry.register_invitation(self.invitation)

    def test_unrelated_retained_corruption_blocks_every_write_path(self) -> None:
        second_secret = "K" * 64
        second_invitation = self._invitation(
            invitation_id="invite-host-b",
            secret=second_secret,
            worker_principal_id="worker-b",
            host_id="host-b",
        )
        self.assertTrue(self.registry.register_invitation(second_invitation))
        self._enroll()
        issuer_calls = tuple(self.issuer.calls)

        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "UPDATE distributed_enrollment_invitations SET receipt_payload = ? "
                "WHERE invitation_id = ?",
                (b"{}", self.invitation.invitation_id),
            )
            connection.commit()

        third_invitation = self._invitation(
            invitation_id="invite-host-c",
            secret="L" * 64,
            worker_principal_id="worker-c",
            host_id="host-c",
        )
        with self.assertRaisesRegex(
            DistributedEnrollmentError,
            "durable enrollment result is invalid",
        ):
            self.registry.register_invitation(third_invitation)

        second_csr = b"\x30\x82public-csr-for-host-b"
        second_request = self._request(
            second_invitation,
            csr=second_csr,
            subject_public_key_digest=digest("host-b-public-key"),
            idempotency_key="enroll-host-b",
        )
        with self.assertRaisesRegex(
            DistributedEnrollmentError,
            "durable enrollment result is invalid",
        ):
            self.registry.enroll(
                second_request,
                invitation_secret=second_secret,
                certificate_signing_request_der=second_csr,
            )
        self.assertEqual(tuple(self.issuer.calls), issuer_calls)

        with closing(sqlite3.connect(self.database)) as connection:
            state = connection.execute(
                "SELECT state FROM distributed_enrollment_invitations "
                "WHERE invitation_id = ?",
                (second_invitation.invitation_id,),
            ).fetchone()
        self.assertEqual(state, ("available",))

    def test_unexpected_sqlite_trigger_is_rejected_as_schema_tampering(self) -> None:
        self.registry.close()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "CREATE TRIGGER reopen_consumed_invitation "
                "AFTER UPDATE OF state ON distributed_enrollment_invitations "
                "WHEN NEW.state = 'consumed' BEGIN "
                "UPDATE distributed_enrollment_invitations SET state = 'available', "
                "accepted_request_digest = NULL, accepted_request_payload = NULL, "
                "receipt_digest = NULL, receipt_payload = NULL, "
                "client_certificate_digest = NULL, certificate_serial_number = NULL, "
                "certificate_der = NULL WHERE invitation_id = NEW.invitation_id; END"
            )
            connection.commit()

        with self.assertRaisesRegex(
            DistributedEnrollmentError,
            "schema differs",
        ):
            self._registry()

    def test_live_schema_injection_cannot_reopen_a_consumed_invitation(self) -> None:
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "CREATE TRIGGER reopen_consumed_invitation "
                "AFTER UPDATE OF state ON distributed_enrollment_invitations "
                "WHEN NEW.state = 'consumed' BEGIN "
                "UPDATE distributed_enrollment_invitations SET state = 'available', "
                "accepted_request_digest = NULL, accepted_request_payload = NULL, "
                "receipt_digest = NULL, receipt_payload = NULL, "
                "client_certificate_digest = NULL, certificate_serial_number = NULL, "
                "certificate_der = NULL WHERE invitation_id = NEW.invitation_id; END"
            )
            connection.commit()

        with self.assertRaisesRegex(DistributedEnrollmentError, "schema differs"):
            self._enroll()
        self.assertEqual(self.issuer.calls, [])

    def test_deleted_invitation_is_detected_by_durable_cardinality(self) -> None:
        self._enroll()
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute(
                "DELETE FROM distributed_enrollment_invitations "
                "WHERE invitation_id = ?",
                (self.invitation.invitation_id,),
            )
            connection.commit()

        with self.assertRaisesRegex(DistributedEnrollmentError, "metadata is invalid"):
            self.registry.check_integrity()
        with self.assertRaisesRegex(DistributedEnrollmentError, "metadata is invalid"):
            self.registry.register_invitation(self.invitation)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
