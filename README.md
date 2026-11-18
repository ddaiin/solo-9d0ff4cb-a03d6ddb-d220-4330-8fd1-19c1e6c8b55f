# api.local 证书热轮换 + mTLS 吊销演示（FastAPI + Python ssl）

值班场景一：给 `api.local` 的 HTTPS 入口换证，不中断正在处理的请求。
值班场景二：采集器持有的客户端证书泄露，立即吊销，阻止它继续访问 HTTPS 入口。

## 组成

| 组件 | 技术 | 端口 | 职责 |
| --- | --- | --- | --- |
| `mgmt` | FastAPI + uvicorn | 8000 | 管理接口：`/docs` 上传 PEM 换证、按序列号吊销客户端证书、下载演示证书 |
| `tls` | Python 标准库 `ssl` + `http.server` | 8443 | `api.local` HTTPS 演示服务，轮询热加载证书；可启用双向 TLS |
| 共享卷 `cert-data` | Docker volume | — | 证书版本存储 `/data/certs`、吊销列表 `revocations.json`、演示 PKI `mtls-demo/` |

## 快速开始

```bash
docker compose up --build
# 管理接口（Swagger UI，可直接上传文件）：
#   http://localhost:8000/docs
# HTTPS 演示服务（自签证书）：
curl -k https://localhost:8443/health
curl -k https://localhost:8443/slow?seconds=5
```

首次启动自动生成覆盖 `api.local` 的自签演示证书 `v0`。

## 双向 TLS（mTLS）

默认**关闭**，保持原有访问方式。启用：

```bash
MTLS_ENABLED=1 docker compose up --build        # Docker
MTLS_ENABLED=1 ./run_local.sh                   # 本地
```

启用后：

- TLS 服务以演示 CA（`<CERT_DATA_DIR>/mtls-demo/demo-ca/ca.pem`，可用
  `MTLS_CA_FILE` 覆盖）为信任锚，`CERT_REQUIRED` 校验客户端——
  **无受信客户端证书的握手直接在 TLS 层被拒绝**；
- 首次启动幂等生成演示 CA 与三张客户端证书：
  `collector-01`、`collector-02`（模拟采集器）、`ops-admin`（模拟值班员）。
  已存在的 CA/证书原样保留（重建 CA 会使已签发证书全部失效）；
- 演示证书可通过管理接口下载（`/demo-pki/...`，仅本地演示用途）或直接在
  数据卷中取用。

```bash
DEMO=data/certs/mtls-demo     # 本地 run_local.sh 时；Docker 部署用 /demo-pki 下载端点
curl -k --cert $DEMO/clients/collector-01.pem --key $DEMO/clients/collector-01.key \
     https://localhost:8443/health
# 注：-k 是因为演示*服务器*证书为自签；mTLS 关注的是客户端证书。
```

## 吊销流程（值班员处置证书泄露）

1. 打开 `http://localhost:8000/docs`；
2. `GET /demo-pki/clients`（或 `GET /mtls/status`）查到泄露证书的**序列号**
   （十进制或 `0x` 十六进制均可）；
3. `POST /certificates/revoke` 表单填入序列号与原因，提交；
4. `GET /certificates/revocations` 查看吊销列表确认结果。

吊销生效语义：

| 场景 | 行为 |
| --- | --- |
| 持已吊销证书的**新连接** | 握手完成后立即被关闭（`verify_request` 准入检查），客户端表现为连接 reset/空回复 |
| 已建立 keep-alive 连接上的**后续请求** | 每个请求处理前复查，返回 `403` 并关闭连接 |
| **已开始处理的在途请求**（如 `/slow`） | 不受影响，照常完成 |
| 未吊销的其他客户端 | 完全不受影响 |

一致性与恢复保证：

- **并发吊销**：`fcntl.flock` 串行化读-改-写，不丢更新；
- **重复提交**：同序列号幂等返回已有记录（`created=false`），不重复计数；
- **重启**：吊销列表在 `revocations.json` 中持久化，重启后照常生效；
- **写入失败**：临时文件 + `os.replace` 原子替换，失败时旧文件逐字节保留，
  内存缓存也不更新；读取遇损坏文件时保留上一份已知良好快照——
  已吊销证书绝不因读取错误而重新放行。

```bash
# 命令行等价操作（注意中文 reason 用 --data-urlencode）
curl -X POST http://localhost:8000/certificates/revoke \
  --data-urlencode "serial=0x271848053bc8ce1adb879f8ee63704f8a737c5ce" \
  --data-urlencode "reason=采集器证书疑似泄露"
```

## 换证规则（不满足任意一条即 400，旧证书继续服务）

1. PEM 可解析，私钥为无加密 PEM；
2. 私钥与叶子证书公钥匹配；
3. 叶子证书 SAN 覆盖 `api.local`（支持 `*.local` 通配）；
4. 证书当前处于有效期内；
5. 落盘前再用 `ssl.SSLContext.load_cert_chain` 试加载，OpenSSL 不接受即拒绝。

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/certificates/current` | 现役版本号、SHA256 指纹、有效期、SAN |
| GET | `/certificates/versions` | 所有已完整保存的版本 |
| POST | `/certificates/rotate` | multipart 上传 `cert`（PEM 链）、`key`（PEM 私钥）、可选 `expected_version` |
| POST | `/certificates/revoke` | 表单 `serial`（十进制/0x 十六进制）、可选 `reason`；重复提交幂等 |
| GET | `/certificates/revocations` | 吊销列表 |
| GET | `/certificates/revocations/{serial}` | 单个序列号吊销状态 |
| GET | `/mtls/status` | mTLS 开关、演示 CA 指纹、客户端序列号与吊销状态 |
| GET | `/demo-pki/ca.pem`、`/demo-pki/clients`、`/demo-pki/clients/{name}/cert.pem`、`.../key.pem` | 演示证书下载（仅本地演示用途） |

```bash
curl -k -X POST http://localhost:8000/certificates/rotate \
  -F cert=@new.pem -F key=@new.key
# 乐观锁/CAS：发起时看到的版本号，过期则 409
curl -k -X POST http://localhost:8000/certificates/rotate \
  -F cert=@new.pem -F key=@new.key -F expected_version=2
```

## 不中断与一致性设计

- **新握手用新证，老连接跑完老请求**：TLS 服务每条新连接从当前
  `SSLContext` 包装；上下文热切换后，已建立连接仍持有旧上下文。
  `ThreadingHTTPServer` 每连接一线程，`/slow` 可验证在途请求不受影响。
- **原子落盘**：新版本先写临时目录（含 fsync）并试加载，再
  `os.replace` 切换 `current.json`；失败清理半成品，绝不触碰现役版本。
  吊销列表同理（临时文件 + 原子替换 + 目录 fsync）。
- **交错保护（CAS）**：`expected_version` 与现役版本不符返回 409；
  较早发起的换证无法覆盖较晚已成功的版本。并发写由 `fcntl.flock` 串行化。
- **吊销两层检查**：新连接在 `verify_request` 按序列号拒绝；keep-alive
  连接逐请求复查（HTTP/1.1 保持连接），在途请求不受 revocation 影响。
- **重启语义**：进程重启后读取最后完整保存的 `current.json` 指向的版本；
  吊销列表同样从磁盘恢复。

## 测试

```bash
pip install -r requirements.txt
PYTHONPATH=. python -m unittest tests.test_cert_store -v   # 换证单元/并发
PYTHONPATH=. python -m unittest tests.test_revocation -v   # 吊销单元/并发/失败恢复
PYTHONPATH=. python -m unittest tests.test_e2e -v          # 端到端（mTLS 关闭，原有行为）
PYTHONPATH=. python -m unittest tests.test_e2e_mtls -v     # 端到端（mTLS 启用）
```

E2E（mTLS 关闭）覆盖：换证生效、在途慢请求不中断、CAS 交错 409、三类校验
失败回退、重启恢复。
E2E（mTLS 启用）覆盖：无证书/不受信证书握手拒绝、吊销后新连接拒绝、
重复提交幂等、在途请求完成 + 同连接后续请求 403、mTLS 下换证、重启后吊销
继续生效。

## 已知限制（演示取舍）

- 新连接的吊销检查在 TLS 握手**完成之后**（Python 标准库 `ssl` 没有验证
  回调），客户端会看到握手成功随即连接被关闭；未使用 CRL/OCSP。
- 吊销是单向操作，未提供“解除吊销”接口（泄露场景不需要）。
- 演示 CA 私钥与客户端私钥存放在数据卷并可经管理接口下载，仅为本地自测
  方便；生产环境应使用正式 CA、独立分发渠道，并给管理面加访问控制。
- 管理接口本身仍是明文 HTTP（localhost 演示），未启用认证。

## 目录

```
app/cert_store.py   服务端证书校验、版本化持久化、CAS、并发锁
app/revocation.py   客户端证书吊销列表（flock + 原子写 + 快照缓存）
app/demo_pki.py     演示 CA 与客户端证书生成（幂等）
app/tls_service.py  ssl 热加载 HTTPS 服务（/health、/slow），mTLS 准入
app/main.py         FastAPI 管理接口（换证 + 吊销 + 演示 PKI 下载）
tests/              单元与端到端测试
docker-compose.yml  mgmt + tls 双服务，共享 cert-data 卷
```
