"""Create the lab's TLS certificate for Nginx (run once, on your laptop).

Usage (in the project folder):
    python -m app.make_cert            # writes secrets/tls_cert and secrets/tls_key

The certificate is self-signed, for 127.0.0.1 and localhost only, and valid for
one year. Browsers warn about it the first time ("not trusted"), which is
expected in a lab: a real deployment uses a certificate from the company's
certificate authority instead. The private key is an ECDSA P-256 key; it is
written to the "secrets" folder (ignored by Git and by the Docker image) and
given only to the Nginx container as a Docker secret.
"""
import argparse
import ipaddress
import os
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID_DAYS = 365


def build_certificate(now: datetime | None = None):
    """A new key and a self-signed server certificate for localhost and 127.0.0.1."""
    now = now or datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RAN Data Security Lab (self-signed)")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                    x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Create the lab TLS certificate for Nginx.")
    parser.add_argument("--folder", default="secrets", help="where to write tls_cert and tls_key (default secrets)")
    parser.add_argument("--force", action="store_true", help="replace an existing certificate")
    args = parser.parse_args(argv)
    folder = Path(args.folder)
    cert_path, key_path = folder / "tls_cert", folder / "tls_key"
    if (cert_path.exists() or key_path.exists()) and not args.force:
        raise SystemExit(f"{cert_path} already exists; use --force to replace it")

    key, certificate = build_certificate()
    folder.mkdir(exist_ok=True)
    if os.name == "posix":
        folder.chmod(stat.S_IRWXU)
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    if os.name == "posix":
        key_path.chmod(0o600)                                  # read by Nginx's master process (root) only
        cert_path.chmod(0o644)
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex(":").upper()
    print(f"Created {cert_path} and {key_path} (valid {VALID_DAYS} days, for localhost and 127.0.0.1)")
    print(f"SHA-256 fingerprint (compare with the browser's certificate viewer): {fingerprint}")


if __name__ == "__main__":
    main(sys.argv[1:])
