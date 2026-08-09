# PersonalSafer 管理服务部署

该部署启动 PostgreSQL、Redis 和管理 API。API 直接终止 HTTPS，并仅在 Agent 路由上接受数据库中处于有效状态的设备证书。Redis 只承担在线通知；Redis 不可用时，终端继续通过 HTTPS 轮询策略和任务。

## 平台约束

- x86-64 Linux 主机，Docker Engine 26 或更高版本，Compose v2；
- 生产环境至少 4 核 CPU、8 GiB 内存、100 GiB 可用 SSD；
- 管理地址必须使用稳定 DNS 名称和 HTTPS，终端需要能够访问 TCP 8443；
- PostgreSQL 数据、Redis AOF 和 `secrets` 必须纳入独立备份；
- CA、策略签名和任务签名私钥不得写入镜像、Git 或环境变量。

## 初始化密钥

在 `deploy/management/secrets` 创建以下文件，并限制为仅部署管理员可读：

```bash
mkdir -p secrets
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out secrets/device-ca.key
openssl req -new -x509 -key secrets/device-ca.key -sha384 -days 3650 \
  -subj "/CN=PersonalSafer Device CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -out secrets/device-ca.crt
openssl genpkey -algorithm ED25519 -out secrets/policy-signing.key
openssl genpkey -algorithm ED25519 -out secrets/task-signing.key
```

`server.crt` 与 `server.key` 应由组织 TLS CA 为 `PS_MANAGEMENT_URL` 的 DNS 名称签发。测试环境可使用自签名证书，但终端注册配置必须固定正确的信任根指纹。

生成服务端主密钥和会话密钥：

```bash
openssl rand -base64 32
openssl rand -hex 48
```

第一项写入 `.env` 的 `PS_MASTER_KEY`，第二项写入 `PS_SESSION_SECRET`。不要提交 `.env` 和 `secrets`。

## 启动与检查

```bash
cp .env.example .env
docker compose config
docker compose up -d --build
docker compose ps
```

就绪探针为 `https://<管理地址>:8443/readyz`。PostgreSQL 或签名材料不可用时返回 503；Redis 不可用时返回 200 并标记 `degraded`。

## 备份与恢复

备份必须同时包含 PostgreSQL、设备 CA 私钥与证书、策略签名私钥、任务签名私钥和 `PS_MASTER_KEY`。恢复演练需验证既有终端无需重新注册即可完成 mTLS、策略验签和任务验签。轮换任一签名密钥前，应先通过带重叠信任期的策略向终端下发新公钥。
