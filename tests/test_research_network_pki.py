from dataclasses import replace
import importlib.util
from pathlib import Path
import tempfile
import time
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.distributed_control import ControlWorkerCapability
from proofgraph_research.distributed_enrollment import DistributedEnrollmentCertificateError, DistributedWorkerEnrollmentRequest
from proofgraph_research.network_pki import Ed25519WorkerCertificateIssuer, create_private_pki, private_file, public_key_digest, worker_bearer


@unittest.skipUnless(importlib.util.find_spec('cryptography'), 'network-runtime extra is absent')
class NetworkPKITests(unittest.TestCase):
    def setUp(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.x509.oid import NameOID
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / 'pki'
        create_private_pki(self.root, ('127.0.0.1', 'localhost'))
        self.issuer = Ed25519WorkerCertificateIssuer((self.root / 'ca.pem').read_bytes(),
                                                    private_file(self.root / 'ca.key'))
        self.key = Ed25519PrivateKey.generate()
        self.csr = (x509.CertificateSigningRequestBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'untrusted-requested-subject')]))
                    .sign(self.key, algorithm=None).public_bytes(serialization.Encoding.DER))
        now = time.time_ns() // 1_000_000
        self.request = DistributedWorkerEnrollmentRequest.bind(
            coordinator_id='coordinator', invitation_id='invitation', invitation_digest=sha256_digest(b'invitation'),
            worker_principal_id='approved-worker', host_id='approved-host', bootstrap_manifest_digest=sha256_digest(b'bootstrap'),
            requested_capabilities=(ControlWorkerCapability(worker_identity_digest=sha256_digest(b'worker'),
                                                           checker_identity_digest=sha256_digest(b'checker')),),
            certificate_signing_request_der=self.csr, subject_public_key_digest=public_key_digest(self.key.public_key()),
            idempotency_key='enroll', issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000)

    def issue(self, request=None, csr=None):
        return self.issuer.issue_worker_certificate(request=self.request if request is None else request,
                                                    certificate_signing_request_der=self.csr if csr is None else csr)

    def test_real_certificate_is_exactly_repeatable_and_uses_authorized_subject(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
        first = self.issue()
        self.assertEqual(first, self.issue())
        certificate = x509.load_der_x509_certificate(first.certificate_der)
        ca = x509.load_pem_x509_certificate((self.root / 'ca.pem').read_bytes())
        certificate.verify_directly_issued_by(ca)
        self.assertEqual(certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, 'approved-worker')
        self.assertFalse(certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        self.assertEqual(list(certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),
                         [ExtendedKeyUsageOID.CLIENT_AUTH])

    def test_csr_substitution_and_public_key_substitution_fail(self):
        with self.assertRaises(DistributedEnrollmentCertificateError):
            self.issue(csr=self.csr[:-1] + bytes([self.csr[-1] ^ 1]))
        with self.assertRaises(DistributedEnrollmentCertificateError):
            self.issue(request=replace(self.request, subject_public_key_digest=sha256_digest(b'other')))

    def test_bearer_derivation_is_scoped_and_replayable(self):
        seed = b'a' * 32
        bearer = worker_bearer(seed, self.request.request_digest)
        self.assertEqual(bearer, worker_bearer(seed, self.request.request_digest))
        self.assertNotEqual(bearer, worker_bearer(seed, sha256_digest(b'other-request')))
        self.assertEqual(len(bearer), 64)

    def test_private_files_reject_symlinks_and_public_modes(self):
        link = self.root / 'linked-key'
        link.symlink_to(self.root / 'ca.key')
        with self.assertRaises(OSError):
            private_file(link)
        (self.root / 'ca.key').chmod(0o644)
        with self.assertRaises(ValueError):
            private_file(self.root / 'ca.key')


if __name__ == '__main__':
    unittest.main()
