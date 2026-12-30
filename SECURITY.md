# 安全策略与生产部署加固指南 (SECURITY)

## 1. 生产部署前必检项
- **切勿使用默认密码或密钥**：上线前必须运行 `bash deploy/init-secrets.sh` 或在 `deploy/.env` 中生成并替换 `OPS_ADMIN_PASS`、`OPS_JWT_SECRET`、`OPS_ENCRYPT_KEY` 及数据库密码，并将 `deploy/.env` 权限限制为 `600`。
- **强制启用 HTTPS / WSS**：控制台与 Agent 通信必须经由 Nginx / 反代终止 TLS 1.2+，切勿在公网明文 HTTP 环境下使用 2FA、JWT、节点令牌或下载 Agent 安装脚本。
- **隔离 Agent 分发与部署配置**：默认 Nginx 配置（[deploy/nginx/center-dashboard.conf](./deploy/nginx/center-dashboard.conf)）仅精确放行 `/deploy/install-agent.sh` 与 `/downloads/ops-agent-linux-{amd64,arm64}`（含 `.sha256` 校验文件），并对 `/deploy/` 其余路径返回 `404`。切勿将整个 `deploy/` 目录或 `deploy/.env`、`deploy/ssl/` 挂载到静态 Web 根目录。
- **数据库仅监听内网回环**：使用 Docker 新建 PostgreSQL / MySQL 时保持仅内网/回环监听，严禁暴露数据库端口至公网。
- **灰度开启 SSH 白名单**：首次在受控机启用 `iptables OPS_GUARD` 时，请务必保持云厂商 VNC 救援控制台及 `--emergency-ips` 应急 IP 可用，避免误配置导致 SSH 失联。

## 2. 对象存储备份安全边界与前提（对照当前实现）
对照当前 [agent/internal/backup/backup.go](./agent/internal/backup/backup.go) 实现，部署前请明确区分以下安全层级，切勿将“只写密钥”等同于“绝对防勒索”：

- **已实现能力**：
  - **本地压缩**：通过 `mysqldump` / `tar -czf` 生成 `.tar.gz` 归档文件；
  - **完整性校验**：上传前在本地计算 `SHA-256` 摘要并随 S3/COS SigV4 请求头 `x-amz-content-sha256` 提交；
  - **传输加密**：当配置的 `Endpoint` 为 `https://` 时经由 TLS 加密传输。
- **风险说明与云端必配前提**：
  - **PutObject 同名覆盖风险**：主机子账号仅授予 `PutObject` 且显式禁止 `DeleteObject`、`DeleteMultipleObjects`、`PutBucketLifecycle` 可阻止直接删除，但如果受管主机被攻陷，攻击者仍可能利用该密钥向已有对象键（Key）重复 `PUT` 空文件或垃圾数据覆盖历史备份。
  - **必须开启版本控制与 WORM**：生产防勒索前提是在对象存储主账号控制台为备份存储桶开启 **版本控制（Bucket Versioning）** 与 **合规保留策略（WORM / Object Lock）**，确保覆盖写入仅产生新版本而无法篡改或提前清除受保护的历史版本。
  - **必须定期执行恢复验证（明确区分“上传成功”与“恢复成功”）**：对象存储返回 `200 OK` 或 `SHA-256` 校验一致仅代表归档文件上传成功，并不等同于业务可恢复。建议每月在隔离环境执行以下演练步骤：
  1. 使用具备只读恢复权限的独立账号从对象存储拉取最近归档包（`.tar.gz`）；
  2. 执行 `sha256sum <archive>.tar.gz` 核对摘要与中心端备份记录一致；
  3. 对数据库备份执行解压与导入至隔离测试实例（`tar -xzf` + `mysql`/`psql` 导入），对目录备份执行解压与权限抽检；
  4. 校验关键业务表行数、应用启动与基础读查询通过后，归档恢复演练记录并清理测试环境。
- **当前版本功能缺口（尚未内置）**：
  1. 尚未实现备份文件**客户端加密**（如需要静态加密，请先在对象存储控制台开启服务端加密 SSE，或等待后续版本提供客户端加密选项）；
  2. 尚未在代码中自动校验目标存储桶是否已开启版本控制与 WORM 合规锁；
  3. 尚未内置自动化异机恢复演练流水线。

## 3. 中心端 SSL 证书最小权限与续期失败恢复
- **容器权限隔离（不挂载 `docker.sock`）**：`server` 仅对共享证书卷 `./ssl`（`/etc/aegisops/ssl`）有写权限，`web` 容器以只读（`:ro`）挂载 `./ssl:/etc/nginx/ssl:ro`。重载仅通过容器内网 `http://web:18081/reload`（共享随机令牌 `OPS_NGINX_RELOAD_TOKEN`，不暴露宿主机端口）执行 `nginx -t && nginx -s reload`，重载后由服务端主动连接 `web:443` 校验实际下发叶证书指纹。
- **私钥与凭据零回显**：上传私钥与 ACME 账户私钥分别以 `0600` 隔离文件及 AES-256-GCM 密文存储，绝不在 API 响应、审计日志或控制台输出中回显；ACME DNS-01 仅允许管理员显式选择已启用且非只读的 `DNSAccount` 及其所属 `ManagedDomain`，挑战 TXT 记录无论成功或异常均按精确记录 ID 自动清理，保留其他解析值且不改动无关业务记录。
- **续期失败恢复**：自动续期仅在 `mode=acme` 且开启自动续期时触发，支持并发去重与指数退避（15m → 24h）并发送 P1 告警。若重载或实测指纹校验失败，系统会自动恢复旧 `server.crt`/`server.key` 并重新重载 Nginx（标记 `deploy_status=rolled_back`，明确区分“已签发”与“已生效”）；管理员亦可在「系统设置 → SSL 证书管理 → 历史证书版本」一键回滚或临时切换上传/自签证书恢复访问。

## 4. 节点凭据生命周期、旧节点迁移与回滚
- **短期一次性注册凭据与长期身份隔离**：创建节点仅签发 15 分钟有效的 `reg_*` 一次性注册凭据（服务端仅保存 SHA-256 摘要，核销时在事务中原子更新 `used_at`，过期或重放均返回 `401`）。注册成功后换发长期节点凭据写入 `/etc/ops-monitor/node.cred`（`chmod 600`），Agent 仅通过 `X-Node-Token` HTTP/WS 请求头认证，不出现在进程参数、URL 查询串或 `systemd` 单元正文。
- **既有旧节点兼容迁移**：服务端 `agentAuthMiddleware` 在节点未被吊销时兼容校验旧 `node.token` 字段，升级中心端不会中断现有节点心跳；建议分批在控制台点击「轮换节点凭据」并重新执行安装命令完成向 `0600` 凭据文件迁移。
- **异常回滚**：若新凭据轮换后因网络隔离导致目标主机未及时更新，可在控制台重新触发「轮换节点凭据」获取新的 15 分钟注册命令，或在紧急情况下通过受控主机本地恢复备份的旧凭据文件并回退中心端数据库快照。

## 5. 私密漏洞反馈方式
如发现安全漏洞（鉴权绕过、SSRF、注入、防火墙策略失效、密钥泄露等），**请勿在公开 Issue 或公开讨论区直接披露利用细节**，请通过以下私密渠道提交：

- **私密反馈邮箱**：发送至 **`yanxue@haitansoft.com`**（邮件标题建议注明 `[Security] AegisOps 漏洞反馈`，仅通过官方邮箱受理，不公开联系电话）。
- **GitHub 仓库渠道**：仓库 [futuresnail/aegisops](https://github.com/futuresnail/aegisops) 如已获访问权限，可通过联系仓库维护者 `@futuresnail` 建立私密沟通。

请在报告中尽量包含：受影响版本或提交哈希、复现步骤、影响范围评估及可选修复建议。当前尚未设立独立 `security@` 专用邮箱、PGP 公钥或对外承诺固定响应 SLA，相关专用安全响应渠道及收件核验待公司正式确认后在本文档补充。
