"""Owner-held Ed25519 CA for the opt-in bounded network research runtime."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import re
import stat

from proofgraph.canonical import sha256_digest, validate_digest
from .distributed_enrollment import DistributedEnrollmentCertificateError, IssuedWorkerCertificate


def private_file(path: str | Path, *, maximum: int = 128 * 1024) -> bytes:
    """Do not follow symlinks or accept another owner's/world-readable secret."""
    path = Path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        metadata = os.fstat(descriptor)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                or stat.S_IMODE(metadata.st_mode) & 0o077 or metadata.st_size > maximum):
            raise ValueError("owner secret file is not private, regular, or bounded")
        payload = os.read(descriptor, maximum + 1)
        if len(payload) > maximum:
            raise ValueError("owner secret file exceeds its bound")
        return payload
    finally:
        os.close(descriptor)


def write_private_new(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, 'wb', closefd=False) as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(descriptor)
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def public_key_digest(key) -> str:
    from cryptography.hazmat.primitives import serialization
    return sha256_digest(key.public_bytes(serialization.Encoding.DER,
                                          serialization.PublicFormat.SubjectPublicKeyInfo))


class Ed25519WorkerCertificateIssuer:
    """Exactly repeatable certificate bytes for an exact authorized request.

    Serial, validity, subject, and signature are deterministic. No certificate
    issuance side effect can get ahead of the PostgreSQL enrollment commit.
    CSR subjects/extensions confer no authority and requested extensions are
    rejected. Only the invitation-bound host/principal enters the leaf.
    """

    def __init__(self, certificate_pem: bytes, private_key_pem: bytes,
                 *, validity_seconds: int = 86_400) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self._ca = x509.load_pem_x509_certificate(certificate_pem)
        self._key = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(self._key, Ed25519PrivateKey):
            raise DistributedEnrollmentCertificateError('network CA must use Ed25519')
        if public_key_digest(self._key.public_key()) != public_key_digest(self._ca.public_key()):
            raise DistributedEnrollmentCertificateError('CA key does not match certificate')
        if not self._ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise DistributedEnrollmentCertificateError('issuer certificate is not a CA')
        if not self._ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            raise DistributedEnrollmentCertificateError('issuer cannot sign certificates')
        if type(validity_seconds) is not int or not 60 <= validity_seconds <= 7 * 86_400:
            raise DistributedEnrollmentCertificateError('worker certificate validity is outside its cap')
        self.validity_seconds = validity_seconds
        self.certificate_digest = sha256_digest(self._ca.public_bytes(serialization.Encoding.DER))

    def issue_worker_certificate(self, *, request, certificate_signing_request_der: bytes):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        if (len(certificate_signing_request_der) > 64 * 1024
                or sha256_digest(certificate_signing_request_der) != request.certificate_signing_request_digest):
            raise DistributedEnrollmentCertificateError('CSR differs from request')
        csr = x509.load_der_x509_csr(certificate_signing_request_der)
        if not csr.is_signature_valid or not isinstance(csr.public_key(), Ed25519PublicKey):
            raise DistributedEnrollmentCertificateError('CSR signature or key type is invalid')
        if csr.extensions:
            raise DistributedEnrollmentCertificateError('worker CSR cannot request extensions')
        if public_key_digest(csr.public_key()) != request.subject_public_key_digest:
            raise DistributedEnrollmentCertificateError('CSR public key differs from request')
        issued = datetime.fromtimestamp(request.issued_at_unix_ms // 1000, timezone.utc)
        start = max(issued - timedelta(seconds=30), self._ca.not_valid_before_utc)
        end = min(issued + timedelta(seconds=self.validity_seconds), self._ca.not_valid_after_utc)
        if end <= start:
            raise DistributedEnrollmentCertificateError('CA validity cannot cover worker certificate')
        serial = int(request.request_digest.removeprefix('sha256:')[:39], 16) or 1
        certificate = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, request.worker_principal_id)]))
            .issuer_name(self._ca.subject).public_key(csr.public_key()).serial_number(serial)
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca.public_key()), critical=False)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True)
            .sign(self._key, algorithm=None))
        return IssuedWorkerCertificate(
            certificate_der=certificate.public_bytes(serialization.Encoding.DER),
            subject_public_key_digest=public_key_digest(certificate.public_key()),
            serial_number=format(serial, 'x'),
            not_before_unix_ms=int(start.timestamp()) * 1000,
            not_after_unix_ms=int(end.timestamp()) * 1000)


def worker_bearer(seed: bytes, request_digest: str) -> str:
    if type(seed) is not bytes or len(seed) != 32:
        raise ValueError('worker credential seed must be exactly 32 bytes')
    validate_digest(request_digest)
    return hmac.new(seed, ('proofgraph-network-worker/1:' + request_digest).encode('ascii'), hashlib.sha256).hexdigest()


def create_private_pki(root: Path, server_names: tuple[str, ...], *, days: int = 7) -> None:
    """Create a fresh, short-lived development CA; never overwrite owner keys."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    if type(days) is not int or not 1 <= days <= 30 or not 1 <= len(server_names) <= 16:
        raise ValueError('development PKI bounds are invalid')
    names = []
    for name in server_names:
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            if re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}', name) is None:
                raise ValueError('server name must be an explicit DNS name or IP address')
            names.append(x509.DNSName(name))
        else:
            names.append(x509.IPAddress(address))
    root.mkdir(mode=0o700)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    ca_key, server_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ProofGraph development CA')])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(seconds=30)).not_valid_after(now + timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .sign(ca_key, algorithm=None))
    server = (x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ProofGraph coordinator')]))
              .issuer_name(subject).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(seconds=30)).not_valid_after(now + timedelta(days=days))
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
              .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
              .add_extension(x509.SubjectAlternativeName(names), critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .sign(ca_key, algorithm=None))
    for name, key in (('ca.key', ca_key), ('server.key', server_key)):
        write_private_new(root / name, key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    for name, certificate in (('ca.pem', ca), ('server.pem', server)):
        write_private_new(root / name, certificate.public_bytes(serialization.Encoding.PEM))
