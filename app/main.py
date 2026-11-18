"""证书轮换与客户端证书吊销管理接口（FastAPI）。

端点（均可在 /docs 直接操作）：
* GET  /health                        存活探针
* GET  /certificates/current          现役证书版本与指纹
* GET  /certificates/versions         已保存版本列表
* POST /certificates/rotate           上传 PEM 证书链与私钥执行换证
* POST /certificates/revoke           按序列号吊销客户端证书（表单提交）
* GET  /certificates/revocations      吊销列表
* GET  /certificates/revocations/{s}  查询单个序列号吊销状态
* GET  /mtls/status                   mTLS 开关、演示 CA 与客户端证书概要
* GET  /demo-pki/ca.pem               下载演示 CA（仅本地演示用途）
* GET  /demo-pki/clients              演示客户端证书列表（含序列号）
* GET  /demo-pki/clients/{name}/cert.pem | key.pem  下载演示客户端证书/私钥

换证规则（详见 app.cert_store.validate_certificate）：
  1. PEM 可解析，私钥为无加密 PKCS#1/PKCS#8；
  2. 私钥与叶子证书公钥匹配；
  3. 叶子证书 SAN 覆盖 api.local（支持 *.local 通配）；
  4. 证书当前处于有效期内。
并发规则：
  * 换证：表单字段 expected_version 用于 CAS，落后即 409；
  * 吊销：flock 串行化 + 原子替换，重复提交幂等，写失败保留此前完整状态。
"""

from __future__ import annotations

import os
import re

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .cert_store import (
    CertificateError,
    CertificateStore,
    StaleVersionError,
)
from .demo_pki import default_demo_dir, ensure_demo_pki, load_demo_summary
from .revocation import RevocationError, RevocationStore, parse_serial
from .tls_service import env_bool

DATA_DIR = os.environ.get("CERT_DATA_DIR", "/data/certs")
DEMO_DIR = os.environ.get("MTLS_DEMO_DIR") or default_demo_dir(DATA_DIR)
MTLS_ENABLED = env_bool("MTLS_ENABLED")
MAX_UPLOAD = 64 * 1024

app = FastAPI(
    title="api.local 证书轮换 / mTLS 吊销管理 API",
    description=(
        "上传 PEM 证书链与私钥热轮换 HTTPS 证书；"
        "启用双向 TLS 后可在此按序列号吊销客户端证书，"
        "吊销对新连接与已建立连接的后续请求即时生效。"
    ),
    version="1.1.0",
)
store = CertificateStore(DATA_DIR)
revocations = RevocationStore(DATA_DIR)


@app.on_event("startup")
def _startup() -> None:
    # 管理面启动即确保存在 v0 自签演示证书；TLS 服务自身也会 bootstrap，
    # 两者共享同一个 /data/certs 卷，bootstrap 是幂等的。
    store.cleanup_temp()
    store.bootstrap()
    # 演示 CA 与客户端证书同样是幂等生成，未启用 mTLS 时也备好，
    # 方便值班员随时下载自测。
    ensure_demo_pki(DEMO_DIR)


# --------------------------------------------------------------------------- #
# 服务端证书轮换（原有功能）
# --------------------------------------------------------------------------- #

class RotateResponse(BaseModel):
    changed: bool
    current: dict
    detail: str


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/certificates/current")
def current_certificate() -> dict:
    state = store.read_state()
    if state is None:  # 理论上 startup 已 bootstrap
        raise HTTPException(status_code=503, detail="尚无可用证书")
    return state.to_dict()


@app.get("/certificates/versions")
def list_versions() -> dict:
    versions = []
    for meta_path in sorted(
        store.versions_dir.glob("v*/meta.json"),
        key=lambda p: int(p.parent.name[1:]),
    ):
        import json

        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        versions.append(meta)
    return {"count": len(versions), "versions": versions}


@app.post("/certificates/rotate", response_model=RotateResponse)
async def rotate_certificate(
    cert: UploadFile = File(..., description="PEM 证书链（叶子在前，可选含中间 CA）"),
    key: UploadFile = File(..., description="PEM 私钥（无加密）"),
    expected_version: int | None = Form(
        default=None,
        description="CAS：客户端发起时看到的现役版本号；若已被更新则拒绝（409）",
    ),
) -> RotateResponse:
    cert_pem = await cert.read()
    key_pem = await key.read()
    if len(cert_pem) > MAX_UPLOAD or len(key_pem) > MAX_UPLOAD:
        raise HTTPException(status_code=413, detail="上传文件超过 64KiB 上限")

    try:
        info, changed = store.rotate(cert_pem, key_pem, expected_version=expected_version)
    except StaleVersionError as exc:
        state = store.read_state()
        raise HTTPException(
            status_code=409,
            detail={
                "error": str(exc),
                "current_version": state.version if state else None,
            },
        ) from exc
    except CertificateError as exc:
        # 任何校验/保存失败：现役版本未被触碰，旧证书继续服务
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(status_code=500, detail=f"证书保存失败，旧版继续服务: {exc}") from exc

    return RotateResponse(
        changed=changed,
        current=info.to_dict(),
        detail=("证书已轮换" if changed else "证书指纹与现役相同，未产生新版本"),
    )


# --------------------------------------------------------------------------- #
# 客户端证书吊销（mTLS）
# --------------------------------------------------------------------------- #

class RevokeResponse(BaseModel):
    created: bool
    entry: dict
    mtls_enabled: bool
    detail: str


@app.post("/certificates/revoke", response_model=RevokeResponse)
def revoke_client_certificate(
    serial: str = Form(
        ...,
        description="客户端证书序列号：十进制或 0x 十六进制",
        examples=["174896231245012332141236251784462042763"],
    ),
    reason: str = Form(default="", description="吊销原因（可选，会记录进吊销列表）"),
) -> RevokeResponse:
    try:
        serial_num = parse_serial(serial)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        entry, created = revocations.revoke(serial_num, reason=reason)
    except RevocationError as exc:
        # 现有吊销列表损坏：不做任何写入，保留现场
        raise HTTPException(
            status_code=500, detail=f"吊销列表读取失败，未做任何修改: {exc}"
        ) from exc
    except OSError as exc:
        # 落盘失败：原子写保证此前完整状态未被触碰
        raise HTTPException(
            status_code=500, detail=f"吊销列表写入失败，此前状态保持完整: {exc}"
        ) from exc

    if not created:
        detail = "该序列号此前已吊销，本次为重复提交（幂等，未新增记录）"
    elif MTLS_ENABLED:
        detail = "已吊销：持该证书的新连接与已建立连接上的后续请求将被拒绝"
    else:
        detail = "已吊销并持久化；当前 mTLS 未启用，启用后立即生效"
    return RevokeResponse(
        created=created, entry=entry, mtls_enabled=MTLS_ENABLED, detail=detail
    )


@app.get("/certificates/revocations")
def list_revocations() -> dict:
    try:
        entries = revocations.list_entries()
    except RevocationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "count": len(entries),
        "revocations": entries,
        "mtls_enabled": MTLS_ENABLED,
    }


@app.get("/certificates/revocations/{serial}")
def revocation_status(serial: str) -> dict:
    try:
        serial_num = parse_serial(serial)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        entry = revocations.find_entry(serial_num)
    except RevocationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        "serial_number": str(serial_num),
        "serial_hex": hex(serial_num),
        "revoked": entry is not None,
        "entry": entry,
    }


# --------------------------------------------------------------------------- #
# mTLS 状态与演示 PKI（仅本地演示用途）
# --------------------------------------------------------------------------- #

@app.get("/mtls/status")
def mtls_status() -> dict:
    summary = load_demo_summary(DEMO_DIR)
    clients = []
    if summary:
        for c in summary["clients"]:
            clients.append({**c, "revoked": revocations.is_revoked(int(c["serial_number"]))})
    try:
        revocation_count = len(revocations.list_entries())
    except RevocationError:
        revocation_count = -1  # 列表损坏，详见 /certificates/revocations 报错
    return {
        "mtls_enabled": MTLS_ENABLED,
        "demo_dir": DEMO_DIR,
        "ca": summary["ca"] if summary else None,
        "clients": clients,
        "revocation_count": revocation_count,
        "note": "演示 CA 与客户端证书仅供本地自测，生产请使用正式 CA",
    }


@app.get("/demo-pki/ca.pem", response_class=FileResponse)
def download_demo_ca() -> FileResponse:
    summary = load_demo_summary(DEMO_DIR)
    if summary is None:
        raise HTTPException(status_code=404, detail="演示 CA 尚未生成")
    return FileResponse(
        summary["ca"]["cert_path"],
        media_type="application/x-pem-file",
        filename="demo-ca.pem",
    )


@app.get("/demo-pki/clients")
def demo_clients() -> dict:
    summary = load_demo_summary(DEMO_DIR)
    if summary is None:
        raise HTTPException(status_code=404, detail="演示 PKI 尚未生成")
    clients = [
        {**c, "revoked": revocations.is_revoked(int(c["serial_number"]))}
        for c in summary["clients"]
    ]
    return {"clients": clients}


_CLIENT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{0,31}$")


@app.get("/demo-pki/clients/{name}/cert.pem", response_class=FileResponse)
def download_demo_client_cert(name: str) -> FileResponse:
    return _demo_client_file(name, "pem")


@app.get("/demo-pki/clients/{name}/key.pem", response_class=FileResponse)
def download_demo_client_key(name: str) -> FileResponse:
    return _demo_client_file(name, "key")


def _demo_client_file(name: str, kind: str) -> FileResponse:
    if not _CLIENT_NAME_RE.match(name):
        raise HTTPException(status_code=400, detail="非法客户端名称")
    clients_dir = os.path.realpath(os.path.join(DEMO_DIR, "clients"))
    path = os.path.realpath(os.path.join(clients_dir, f"{name}.{kind}"))
    if not path.startswith(clients_dir + os.sep) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"演示客户端 {name} 不存在")
    return FileResponse(path, media_type="application/x-pem-file")
