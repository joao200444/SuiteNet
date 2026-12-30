import base64
import datetime
import ipaddress
import re
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ..paths import CERTS

CA_NAME = "SuiteNet CA"
SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


def _write_private_key(path, key):
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )


class CertAuthority:
    def __init__(self, folder=None):
        self._folder = folder or CERTS
        self._folder.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._contexts = {}
        self._ca_key_path = self._folder / "ca.key"
        self._ca_cert_path = self._folder / "ca.pem"
        self._leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._load_or_create()

    @property
    def pem_path(self):
        return self._ca_cert_path

    @property
    def der_path(self):
        return self._folder / "suitenet-ca.cer"

    def _load_or_create(self):
        if self._ca_key_path.exists() and self._ca_cert_path.exists():
            self._ca_key = serialization.load_pem_private_key(
                self._ca_key_path.read_bytes(), password=None
            )
            self._ca_cert = x509.load_pem_x509_certificate(self._ca_cert_path.read_bytes())
        else:
            self._create_ca()
        self.der_path.write_bytes(self._ca_cert.public_bytes(serialization.Encoding.DER))

    def _create_ca(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SuiteNet"),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME),
            ]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        _write_private_key(self._ca_key_path, key)
        self._ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self._ca_key = key
        self._ca_cert = cert

    def _san_for(self, host):
        try:
            return x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            return x509.DNSName(host)

    def _issue(self, host):
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(self._ca_cert.subject)
            .public_key(self._leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName([self._san_for(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self._ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self._leaf_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .sign(self._ca_key, hashes.SHA256())
        )
        return cert

    def context_for(self, host):
        key = host.lower()
        with self._lock:
            cached = self._contexts.get(key)
            if cached:
                return cached
            cert = self._issue(key)
            folder = self._folder / "leaf"
            folder.mkdir(exist_ok=True)
            stem = SAFE_NAME.sub("_", key)
            cert_path = folder / f"{stem}.pem"
            key_path = folder / f"{stem}.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            _write_private_key(key_path, self._leaf_key)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert_path), str(key_path))
            context.set_alpn_protocols(["http/1.1"])
            self._contexts[key] = context
            return context

    def spki_hash(self):
        der = self._ca_cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        digest = hashes.Hash(hashes.SHA256())
        digest.update(der)
        return base64.b64encode(digest.finalize()).decode("ascii")

    def info(self):
        return {
            "pem": str(self.pem_path),
            "cer": str(self.der_path),
            "folder": str(self._folder),
            "subject": CA_NAME,
        }
