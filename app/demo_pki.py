"""本地演示 CA 与客户端证书（仅供双向 TLS 演示/自测使用）。

目录布局（默认 ``<CERT_DATA_DIR>/mtls-demo``）::

    demo-ca/ca.pem        演示 CA 证书（自签根，TLS 服务用它校验客户端）
    demo-ca/ca-key.pem    演示 CA 私钥（0o600）
    clients/collector-01.pem / .key   模拟“采集器”客户端证书 ×2
    clients/collector-02.pem / .key
    clients/ops-admin.pem    / .key   模拟值班员自己的客户端证书

幂等语义：
* 已存在的 CA 原样保留——重建 CA 会使所有已签发客户端证书立即失效；
* 已存在且确由当前 CA 签发的客户端证书原样保留，缺失或损坏的重新签发；
* 多进程同时执行由 flock 串行化，文件均为原子替换写入。

注意：这是**演示用途**的 CA，私钥与证书放在数据目录里并通过管理接口提供
下载，仅为方便本地 curl 自测；生产环境应使用正式 CA 与独立分发渠道。
"""

from __future__ import annotations

import datetime as _dt
import fcntl
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEMO_CLIENT_NAMES = ("collector-01", "collector-02", "ops-admin")
CA_COMMON_NAME = "api.local demo CA (mTLS)"
CLIENT_ORG = "api.local demo clients"
CA_VALID_DAYS = 3650
CLIENT_VALID_DAYS = 825


def default_demo_dir(data_dir: str | os.PathLike) -> str:
    return str(Path(data_dir) / "mtls-demo")


# --------------------------------------------------------------------------- #
# 内部工具
# --------------------------------------------------------------------------- #

def _write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _create_ca() -> tuple[x509.Certificate, bytes, bytes]:
    key = _new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME)])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=CA_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert, cert.public_bytes(serialization.Encoding.PEM), _key_pem(key)


def _create_client_cert(
    name: str, ca_cert: x509.Certificate, ca_key
) -> tuple[bytes, bytes]:
    key = _new_key()
    now = _dt.datetime.now(_dt.timezone.utc)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, CLIENT_ORG),
            x509.NameAttribute(NameOID.COMMON_NAME, name),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=1))
        .not_valid_after(now + _dt.timedelta(days=CLIENT_VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), _key_pem(key)


def _signed_by_ca(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    if cert.issuer != ca_cert.subject:
        return False
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:  # noqa: BLE001 - 验签失败即视为不由该 CA 签发
        return False
    return True


def _cert_summary(cert: x509.Certificate) -> dict:
    return {
        "serial_number": str(cert.serial_number),
        "serial_hex": hex(cert.serial_number),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "subject_cn": (
            cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            if cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            else ""
        ),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
    }


# --------------------------------------------------------------------------- #
# 对外接口
# --------------------------------------------------------------------------- #

def ensure_demo_pki(base_dir: str | os.PathLike) -> dict:
    """确保演示 CA 与全部演示客户端证书存在，返回概要信息（幂等）。"""
    base = Path(base_dir)
    ca_dir = base / "demo-ca"
    clients_dir = base / "clients"
    ca_dir.mkdir(parents=True, exist_ok=True)
    clients_dir.mkdir(parents=True, exist_ok=True)

    lock = open(base / ".pki.lock", "a+")
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)

        ca_cert_path = ca_dir / "ca.pem"
        ca_key_path = ca_dir / "ca-key.pem"
        ca_cert = ca_key = None
        if ca_cert_path.is_file() and ca_key_path.is_file():
            try:
                ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
                ca_key = serialization.load_pem_private_key(
                    ca_key_path.read_bytes(), password=None
                )
            except (ValueError, TypeError):
                ca_cert = ca_key = None  # 损坏则重建
        if ca_cert is None:
            ca_cert, ca_pem, ca_key_pem = _create_ca()
            _write_atomic(ca_cert_path, ca_pem)
            _write_atomic(ca_key_path, ca_key_pem, mode=0o600)
            ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)

        clients = []
        for name in DEMO_CLIENT_NAMES:
            cert_path = clients_dir / f"{name}.pem"
            key_path = clients_dir / f"{name}.key"
            cert = None
            if cert_path.is_file() and key_path.is_file():
                try:
                    candidate = x509.load_pem_x509_certificate(cert_path.read_bytes())
                    if _signed_by_ca(candidate, ca_cert):
                        cert = candidate
                except (ValueError, TypeError):
                    cert = None
            if cert is None:
                cert_pem, key_pem = _create_client_cert(name, ca_cert, ca_key)
                _write_atomic(cert_path, cert_pem)
                _write_atomic(key_path, key_pem, mode=0o600)
                cert = x509.load_pem_x509_certificate(cert_pem)
            clients.append(
                {
                    "name": name,
                    "cert_path": str(cert_path),
                    "key_path": str(key_path),
                    **_cert_summary(cert),
                }
            )

        return {
            "base_dir": str(base),
            "ca": {
                "cert_path": str(ca_cert_path),
                "key_path": str(ca_key_path),
                **_cert_summary(ca_cert),
            },
            "clients": clients,
        }
    finally:
        lock.close()


def load_demo_summary(base_dir: str | os.PathLike) -> dict | None:
    """只读加载演示 PKI 概要；CA 不存在返回 None（不创建任何文件）。"""
    base = Path(base_dir)
    ca_cert_path = base / "demo-ca" / "ca.pem"
    if not ca_cert_path.is_file():
        return None
    try:
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    except (ValueError, OSError):
        return None
    clients = []
    clients_dir = base / "clients"
    for name in DEMO_CLIENT_NAMES:
        cert_path = clients_dir / f"{name}.pem"
        key_path = clients_dir / f"{name}.key"
        if not cert_path.is_file():
            continue
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        except (ValueError, OSError):
            continue
        clients.append(
            {
                "name": name,
                "cert_path": str(cert_path),
                "key_path": str(key_path),
                "key_available": key_path.is_file(),
                **_cert_summary(cert),
            }
        )
    return {
        "base_dir": str(base),
        "ca": {
            "cert_path": str(ca_cert_path),
            **_cert_summary(ca_cert),
        },
        "clients": clients,
    }
