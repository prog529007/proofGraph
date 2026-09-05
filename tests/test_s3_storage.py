from __future__ import annotations

from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.interfaces import Storage  # noqa: E402
from proofgraph.storage import (  # noqa: E402
    BlobConflictError,
    BlobIntegrityError,
    BlobNotFound,
    ContentAddressedStore,
    S3ContentAddressedStore,
    StorageError,
    content_id_for_bytes,
)


SERVICE_IDENTITY = sha256_digest(
    canonical_json_bytes(
        {
            "endpoint_ca_digest": sha256_digest(b"test endpoint CA"),
            "profile": "test.s3-service/1",
            "region": "test-1",
        }
    )
)


class FakeClientError(Exception):
    def __init__(self, code: str, status: int) -> None:
        super().__init__("object client request failed")
        self.response = {
            "Error": {"Code": code},
            "ResponseMetadata": {"HTTPStatusCode": status},
        }


class FakeBody:
    def __init__(self, payload: bytes, *, chunk_size: int | None = None) -> None:
        self.payload = payload
        self.chunk_size = chunk_size
        self.offset = 0
        self.read_sizes: list[int] = []
        self.closed = False

    def read(self, amount: int) -> bytes:
        self.read_sizes.append(amount)
        if self.offset == len(self.payload):
            return b""
        size = amount
        if self.chunk_size is not None:
            size = min(size, self.chunk_size)
        chunk = self.payload[self.offset : self.offset + size]
        self.offset += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.put_calls: list[dict[str, object]] = []
        self.get_calls: list[dict[str, object]] = []
        self.returned_bodies: list[FakeBody] = []
        self.length_overrides: dict[tuple[str, str], object] = {}
        self.chunk_size: int | None = None
        self.vanish_on_precondition = False
        self.put_error: Exception | None = None
        self.secret_access_key = "must-not-enter-backend-identity"

    def put_object(self, **kwargs: object) -> dict[str, object]:
        self.put_calls.append(dict(kwargs))
        if self.put_error is not None:
            raise self.put_error
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        body = kwargs["Body"]
        assert isinstance(bucket, str)
        assert isinstance(key, str)
        assert isinstance(body, bytes)
        location = (bucket, key)
        if location in self.objects:
            if self.vanish_on_precondition:
                del self.objects[location]
            raise FakeClientError("PreconditionFailed", 412)
        self.objects[location] = body
        return {"ETag": "not-a-content-digest"}

    def get_object(self, **kwargs: object) -> dict[str, object]:
        self.get_calls.append(dict(kwargs))
        bucket = kwargs["Bucket"]
        key = kwargs["Key"]
        assert isinstance(bucket, str)
        assert isinstance(key, str)
        location = (bucket, key)
        try:
            payload = self.objects[location]
        except KeyError as exc:
            raise FakeClientError("NoSuchKey", 404) from exc
        body = FakeBody(payload, chunk_size=self.chunk_size)
        self.returned_bodies.append(body)
        return {
            "Body": body,
            "ContentLength": self.length_overrides.get(location, len(payload)),
        }


def make_store(
    client: FakeS3Client,
    *,
    max_object_bytes: int = 64,
    ordinary_prefix: str = "proofgraph/v1/objects/sha256",
    quarantine_prefix: str = "proofgraph/v1/quarantine/sha256",
) -> S3ContentAddressedStore:
    return S3ContentAddressedStore(
        client,
        bucket="proofgraph-test",
        service_identity_digest=SERVICE_IDENTITY,
        ordinary_prefix=ordinary_prefix,
        quarantine_prefix=quarantine_prefix,
        max_object_bytes=max_object_bytes,
    )


class S3ContentAddressedStoreTests(unittest.TestCase):
    def test_conditional_put_is_idempotent_and_revalidated(self) -> None:
        client = FakeS3Client()
        client.chunk_size = 3
        store = make_store(client)
        payload = b"immutable bytes"
        content_id = content_id_for_bytes(payload)

        self.assertIsInstance(store, ContentAddressedStore)
        self.assertIsInstance(store, Storage)
        self.assertEqual(store.put(payload), content_id)
        self.assertEqual(store.put(bytearray(payload)), content_id)
        self.assertEqual(store.get(content_id), payload)

        expected_key = (
            "proofgraph/v1/objects/sha256/"
            f"{content_id[7:9]}/{content_id[9:]}"
        )
        self.assertEqual(store.key_for(content_id), expected_key)
        self.assertEqual(len(client.objects), 1)
        self.assertEqual(len(client.put_calls), 2)
        for call in client.put_calls:
            self.assertEqual(call["IfNoneMatch"], "*")
            self.assertEqual(call["ContentLength"], len(payload))
            self.assertEqual(call["Body"], payload)
        self.assertTrue(all(body.closed for body in client.returned_bodies))
        self.assertTrue(
            all(
                max(body.read_sizes, default=0) <= len(payload) + 1
                for body in client.returned_bodies
            )
        )

    def test_ordinary_and_quarantine_keys_are_strictly_separate(self) -> None:
        client = FakeS3Client()
        store = make_store(client)
        payload = b"same digest, distinct trust domains"
        content_id = store.put(payload)
        quarantined_id = store.quarantine_bytes(payload, reason="untrusted output")

        self.assertEqual(quarantined_id, content_id)
        ordinary_key = store.key_for(content_id)
        quarantine_key = store.key_for(content_id, quarantined=True)
        self.assertNotEqual(ordinary_key, quarantine_key)
        self.assertTrue(ordinary_key.startswith(f"{store.ordinary_prefix}/"))
        self.assertTrue(quarantine_key.startswith(f"{store.quarantine_prefix}/"))
        self.assertEqual(len(client.objects), 2)
        self.assertEqual(store.get(content_id), payload)
        self.assertEqual(store.get_quarantined(content_id), payload)

        for ordinary, quarantine in (
            ("shared", "shared"),
            ("shared", "shared/quarantine"),
            ("shared/objects", "shared"),
        ):
            with self.subTest(ordinary=ordinary, quarantine=quarantine):
                with self.assertRaises(ValueError):
                    make_store(
                        FakeS3Client(),
                        ordinary_prefix=ordinary,
                        quarantine_prefix=quarantine,
                    )

    def test_prefixes_are_canonical_and_content_ids_cannot_change_keys(self) -> None:
        malformed = (
            "",
            "/absolute",
            "trailing/",
            "double//slash",
            "parent/../escape",
            "dot/./segment",
            "back\\slash",
            " whitespace",
            "control\x00byte",
        )
        for prefix in malformed:
            with self.subTest(prefix=prefix):
                with self.assertRaises(ValueError):
                    make_store(FakeS3Client(), ordinary_prefix=prefix)

        store = make_store(FakeS3Client())
        for content_id in ("../../secret", "a" * 64, "sha256:" + "A" * 64):
            with self.subTest(content_id=content_id):
                with self.assertRaises(StorageError):
                    store.key_for(content_id)

    def test_backend_identity_is_canonical_and_secret_free(self) -> None:
        first_client = FakeS3Client()
        second_client = FakeS3Client()
        second_client.secret_access_key = "a-different-secret"
        first = make_store(first_client)
        second = make_store(second_client)

        self.assertEqual(first.backend_identity_digest, second.backend_identity_digest)
        self.assertEqual(
            first.object_service_identity_digest,
            first.backend_identity_digest,
        )
        identity_bytes = canonical_json_bytes(first.backend_identity_fields)
        self.assertEqual(sha256_digest(identity_bytes), first.backend_identity_digest)
        self.assertNotIn(first_client.secret_access_key.encode(), identity_bytes)
        self.assertNotIn("client", first.backend_identity_fields)
        self.assertNotIn("credentials", first.backend_identity_fields)
        self.assertNotEqual(
            first.backend_identity_digest,
            make_store(FakeS3Client(), max_object_bytes=63).backend_identity_digest,
        )

    def test_expected_id_and_write_bound_fail_before_client_call(self) -> None:
        client = FakeS3Client()
        store = make_store(client, max_object_bytes=4)
        with self.assertRaises(BlobIntegrityError):
            store.put(b"data", expected_id=content_id_for_bytes(b"other"))
        with self.assertRaises(StorageError):
            store.put(b"12345")
        self.assertEqual(client.put_calls, [])

    def test_read_bound_rejects_declared_oversize_without_reading(self) -> None:
        client = FakeS3Client()
        store = make_store(client, max_object_bytes=4)
        payload = b"12345"
        content_id = content_id_for_bytes(payload)
        location = (store.bucket, store.key_for(content_id))
        client.objects[location] = payload

        with self.assertRaises(BlobIntegrityError):
            store.get(content_id)
        body = client.returned_bodies[-1]
        self.assertEqual(body.read_sizes, [])
        self.assertTrue(body.closed)

    def test_reads_require_exact_declared_length(self) -> None:
        for adjustment in (-1, 1):
            with self.subTest(adjustment=adjustment):
                client = FakeS3Client()
                store = make_store(client)
                payload = b"length checked"
                content_id = content_id_for_bytes(payload)
                location = (store.bucket, store.key_for(content_id))
                client.objects[location] = payload
                client.length_overrides[location] = len(payload) + adjustment

                with self.assertRaises(BlobIntegrityError):
                    store.get(content_id)
                self.assertTrue(client.returned_bodies[-1].closed)

        client = FakeS3Client()
        store = make_store(client)
        payload = b"length checked"
        content_id = content_id_for_bytes(payload)
        location = (store.bucket, store.key_for(content_id))
        client.objects[location] = payload
        client.length_overrides[location] = True
        with self.assertRaises(BlobIntegrityError):
            store.get(content_id)

    def test_hash_corruption_fails_closed_for_get_contains_and_put(self) -> None:
        client = FakeS3Client()
        store = make_store(client)
        trusted = b"trusted bytes"
        content_id = content_id_for_bytes(trusted)
        location = (store.bucket, store.key_for(content_id))
        client.objects[location] = b"corrupt bytes"

        with self.assertRaises(BlobIntegrityError):
            store.get(content_id)
        with self.assertRaises(BlobIntegrityError):
            store.contains(content_id)
        with self.assertRaises(BlobIntegrityError):
            store.put(trusted)
        self.assertEqual(client.objects[location], b"corrupt bytes")

    def test_precondition_race_without_readable_winner_is_a_conflict(self) -> None:
        client = FakeS3Client()
        client.vanish_on_precondition = True
        store = make_store(client)
        payload = b"contended"
        content_id = content_id_for_bytes(payload)
        location = (store.bucket, store.key_for(content_id))
        client.objects[location] = payload

        with self.assertRaises(BlobConflictError):
            store.put(payload)
        self.assertNotIn(location, client.objects)

    def test_not_found_and_unknown_client_failures_are_distinct(self) -> None:
        client = FakeS3Client()
        store = make_store(client)
        missing = content_id_for_bytes(b"missing")
        self.assertFalse(store.contains(missing))
        with self.assertRaises(BlobNotFound):
            store.get(missing)

        client.put_error = RuntimeError("internal credential text is not surfaced")
        with self.assertRaisesRegex(StorageError, "conditional object publication"):
            store.put(b"new payload")

    def test_custom_error_classifiers_support_compatible_clients(self) -> None:
        class CompatibleError(Exception):
            pass

        class CompatibleClient(FakeS3Client):
            def get_object(self, **kwargs: object) -> dict[str, object]:
                raise CompatibleError("absent")

        store = S3ContentAddressedStore(
            CompatibleClient(),
            bucket="compatible",
            service_identity_digest=SERVICE_IDENTITY,
            max_object_bytes=16,
            is_not_found=lambda exc: isinstance(exc, CompatibleError),
        )
        self.assertFalse(store.contains(content_id_for_bytes(b"missing")))


if __name__ == "__main__":
    unittest.main()
