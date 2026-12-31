<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./web/public/prism-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./web/public/prism.svg">
    <img alt="AegisOps 海滩云卫 Logo" src="./web/public/prism.svg" width="84" height="84">
  </picture>
</p>

<h1 align="center">AegisOps 海滩云卫 · 多云零信任运维与安全监控大盘</h1>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-blue.svg" alt="License: GPL-3.0-only"></a>
  <img src="https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.22+">
  <img src="https://img.shields.io/badge/Frontend-React%2018%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black" alt="React 18 + TypeScript">
  <img src="https://img.shields.io/badge/DB-SQLite%20%7C%20PostgreSQL%20%7C%20MySQL-4479A1" alt="Databases">
  <img src="https://img.shields.io/badge/Repository-Public-10b981" alt="Repo Status">
  <a href="https://github.com/futuresnail/aegisops/issues"><img src="https://img.shields.io/badge/Issues-Welcome-0284c7" alt="Issues Welcome"></a>
  <a href="https://github.com/futuresnail/aegisops/pulls"><img src="https://img.shields.io/badge/PRs-Welcome-10b981" alt="PRs Welcome"></a>
</p>

> 面向中小团队与独立开发者的多云服务器安全运维控制台：专为协助抵御 AI 自动化暴力破解、降低勒索删改备份风险与治理多云资产失管而设计（在遵守最小权限与云端版本控制/WORM 等前提下提供分层防护）。

![海滩云卫总览大盘，展示访问分布、资源趋势和待处理告警](docs/screenshots/overview.png)

*本页截图均使用本地演示数据。* [获取社区版或咨询企业版](#版本与获取方式) · [系统架构](#系统架构) · [快速部署](#quick-start) · [贡献指南](./CONTRIBUTING.md) · [更新日志](./CHANGELOG.md)

## 版本与获取方式

本项目分为 **社区版（`GPL-3.0-only`）** 与 **企业版（独立商业授权）**，均由 **河北海滩科技发展有限公司** 维护与发行：

### 1. 社区版（`GPL-3.0-only`）
- **源码获取**：GitHub 公开仓库 [futuresnail/aegisops](https://github.com/futuresnail/aegisops)，支持一行命令极速安装（默认裸机零 Docker，也支持 Docker Compose 交互式切换）。
- **一键安装入口**：`curl -fsSL https://raw.githubusercontent.com/futuresnail/aegisops/main/deploy/install-center.sh | sudo bash`（或克隆后运行 [deploy/install-center.sh](./deploy/install-center.sh)）。
- **合规商用与 GPL-3.0-only 许可边界**：
  - **允许合规商用**：社区版允许在遵守 [GNU General Public License v3.0 (`GPL-3.0-only`)](./LICENSE) 条款的前提下用于个人、企业内部运维或商业场景。
  - **内部自用与网络服务**　仅在同一组织内部使用、修改服务端，或仅让用户通过网络与服务端交互且未交付其副本，一般无须公开服务端补丁。
  - **交付软件副本**　向外部用户分发受 GPL 覆盖的软件时，请保留版权及许可声明，随附许可证，并按条款标明修改。分发二进制 Agent、容器镜像或发往浏览器的压缩前端代码时，请按 [GPL 第 6 条](./LICENSE) 的适用方式向接收方提供相应版本的对应源码。无需为此把整个私有仓库改为公开。
  - **商业授权**　遵守 GPL 条款即可收费分发。如需在其他条款下闭源分发公司有权另行授权的代码，可联系河北海滩科技发展有限公司。第三方组件仍适用各自许可。

### 2. 企业版（独立商业授权）
- **授权与服务主体**：**河北海滩科技发展有限公司**
- **咨询、商业授权与交付流程**：
  1. **发起咨询**：请发送邮件至商务邮箱 **`yanxue@haitansoft.com`**（仅通过官方邮箱对接，不公开联系电话），或通过 [futuresnail/aegisops](https://github.com/futuresnail/aegisops) 联系仓库维护者 `@futuresnail` 对接河北海滩科技发展有限公司商务团队；
  2. **需求评估与授权确认**：双方确认部署规模、功能定制化需求（如企业内部系统集成、定制报表或交付支持范围）及商业授权条款；
  3. **协议签署与交付**：签署正式商业授权协议后，按约定完成商业版本授权与私有化交付。

## 界面预览

| 访问授权中心 | 备份健康 |
| --- | --- |
| [![按服务和时长授权当前 IP](docs/screenshots/access.png)](docs/screenshots/access.png) | [![查看备份任务状态、体积变化和最近恢复点](docs/screenshots/backup.png)](docs/screenshots/backup.png) |
| 选择允许访问的服务和有效期，随时撤销授权。 | 查看最近成功备份，定位超时和体积异常的任务。 |

## 系统架构

```mermaid
flowchart LR
    Admin["管理员 / 受邀人浏览器"] -->|HTTPS / 2FA| Nginx["中心端 Nginx 网关<br/>/api/ · /deploy/install-agent.sh<br/>/downloads/ops-agent-*"]
    Nginx --> Server["Go 中心端 API & 调度<br/>(server/)"]
    Server --> DB["数据库<br/>SQLite / PostgreSQL / MySQL"]
    Server <-->|WSS 心跳与策略下发| Agent["受控节点轻量 Agent<br/>(agent/)"]
    Agent --> Gate["零信任门禁<br/>TLS SNI / iptables / Nginx 444"]
    Agent -->|HTTPS PutObject + SHA256| COS["对象存储 COS / S3<br/>(云端开启版本控制 + WORM)"]
```

## 核心能力

- **三模式宿主机防火墙接管 + 节点互联 Mesh + 原始防火墙自动备份还原**
  - 支持 **只读观察 / 部分接管（公开 80/443 等指定端口）/ 全部接管** 三模式切换；接管前自动备份宿主机原始防火墙规则与开关状态，切回只读模式时自动无损还原。
  - 支持按节点开启 **节点间互联（Mesh）** 并自定义互联端口范围，中心端 WSS 通道内置防自锁保护；SSH 支持固定白名单（如 Docker/Jenkins 内网定向放行）与动态放行双轨策略。
  - 混部署零信任隐身门禁（TLS SNI / 独立端口 DROP / Nginx 444）：自动发现宝塔与标准 Nginx 站点，未授权 IP 访问直接 444 静默断连并上报拦截日志。
- **纵览大盘地理流量图 + IP 访问历史 Gzip 归档与链路拓扑**
  - 世界/中国地图同步展示放行与拦截流量（按区域自动汇聚，支持 1x–5x 流量速度映射与拦截呼吸灯动效），IP 访问记录支持翻页、展示最后访问时间。
  - **冷热分层自动压缩**：历史 IP 访问/拦截日志按天以 Gzip 最高压缩比归档为 `.jsonl.gz`，查看历史或点击指定日期压缩包时**自动实时解压**并合并分页展示。
  - **中文链路解读与网络拓扑图**：记录对方访问方式与 Gzip 压缩链路快照，点击任意记录即可展开交互式多跳网络拓扑（`来源终端 → 公网/代理/Docker 路由 → 云边界网关 → 宿主机防火墙 / Nginx 444 门禁 → 目标服务`），并支持节点拓扑图（含第 4 列对象存储备份池，支持 PNG / XMind JSON 导出）。
- **动态宽带一键放行 & 长期多 IP / 一次性邮件邀请通道**
  - 针对家用宽带 IP 不固定痛点，登录大盘一键放行当前公网 IP（支持 2 小时至 1 年多档有效期）；支持签发 **长期多 IP 通道**（受邀人凭自身 2FA 自主换 IP 并决定是否撤销旧 IP）或一次性邮件核销链接。
- **多云对象存储备份池 + 树形穿梭框选文件 + 防勒索权限审计**
  - 支持配置多个 S3 兼容对象存储桶（腾讯云 COS、阿里云 OSS、华为云 OBS、七牛云、Cloudflare R2、AWS S3、MinIO），密钥 AES-256-GCM 加密存储，默认按 `<服务器IP>/<前缀>` 自动隔离目录。
  - **防勒索权限自动/手动四步审计**：支持一键测试与「1.上传 / 2.读取 / 3.编辑 / 4.删除」手动分步实测；检测到 `DeleteObject` 权限触发高危红警，允许同名覆盖则黄色提醒确认云端已开启文件版本控制。
  - **远程文件树形穿梭框多选 + 类 `.gitignore` 忽略规则**：支持通过 Agent WSS 免密通道（或 SSH 密码/密钥）懒加载远程服务器目录树多选文件/文件夹，内置目录与后缀快捷忽略项并实时在树中预览忽略状态；配合多格式压缩计划（`tar.gz` / `zip` / `tar.xz` / 不压缩直传）与可视化 Cron 定时计划。
  - **重要风险提示与当前缺口**：
    1. **同名覆盖风险与 WORM 前提**：生产防勒索**必须**在对象存储主账号控制台收回 `DeleteObject` 权限，并开启**存储桶版本控制（Versioning）**与**合规保留策略（WORM / Object Lock）**，定期在隔离环境执行**恢复验证**。
    2. **当前尚未内置的能力**：当前版本尚未实现备份文件**客户端加密**（请优先在存储桶侧开启服务端加密 SSE），也尚未内置自动化恢复演练流水线。
    3. **恢复验证与演练步骤（上传成功 ≠ 恢复成功）**：建议按月在隔离恢复机执行：① 下载最新归档；② 校验本地 `sha256sum` 与控制台记录一致；③ 解压试导入测试库/目录；④ 验证业务核心查询通过后记录演练结果。
- **多云域名、TLS 证书守护与零编译滚动升级**
  - 统一纳管阿里云 DNS、DNSPod、Cloudflare 解析记录，支持 ACME DNS-01 自动签发续期、证书到期提醒与故障切换演练。
  - 三层防绕过登录（高清滑块拼图 + TOTP 2FA + 阿里云/腾讯云 SMS 或 SMTP 邮箱验证码）+ `aops` 应急命令 + 每日中文 PDF 运维日报 + 远程虚拟终端（WSS 免密 / SSH 密码与密钥）+ GHCR 多架构**零编译预构建镜像**一键升级与指定节点 Agent 在线滚动升级。

<a id="quick-start"></a>

## 快速开始（新用户首次上线完整步骤）

首次试装请先阅读[单台服务器部署与验收手册](./docs/服务器试装与验收.md)，包含登录引导、证书信任、同机 Agent 接入、重启验证及回退步骤。

### 1. 一行命令安装中心端（自动生成随机密钥、引导 TLS 证书并严格健康检查）

```bash
curl -fsSL https://raw.githubusercontent.com/futuresnail/aegisops/main/deploy/install-center.sh | sudo bash
```

> **资源规格与防护边界说明**：
> - **中心端资源建议**：建议预留 **4 GB 内存**作为 Docker 多阶段前端与 Go 交叉编译构建余量；2 核 2 GB 机型试装尚待实机验证。
> - **协议与端口授权边界**：新建授权表单默认勾选「TCP + UDP 全端口（1–65535）」，仅对当前获授权来源 IP、选定目标节点、有效期内及 `AccessPolicy` 策略允许范围内的节点显式受保护端口生效；不会向公网开放、不会自动开启防火墙、不会改变官网 80/443 公网直通，也不绕过共享 443 的 Git/Jenkins 应用鉴权。当前防火墙管理覆盖 **Linux IPv4 `INPUT` 链（`iptables`）**，对已建立连接（`ESTABLISHED,RELATED`）与 UDP conntrack 状态不做未验证的强制即时断流；IPv6、纯 `nftables` 与 Docker `FORWARD` 转发链暂未自动接管。
> - **默认 Docker 镜像构建**（[deploy/Dockerfile.web](./deploy/Dockerfile.web)）会通过多阶段构建自动编译 `ops-agent-linux-amd64`、`ops-agent-linux-arm64`（含强制校验 `.sha256`）与零 `docker.sock` 的内网 Nginx 重载器 `ops-nginx-reloader`；[deploy/nginx/center-dashboard.conf](./deploy/nginx/center-dashboard.conf) 仅精确暴露 `/deploy/install-agent.sh` 与 `/downloads/*`（其余 `/deploy/` 路径返回 `404`，避免暴露 `deploy/.env` 等敏感文件，且缺失文件绝不回退前端 HTML）。

### 2. 首次安全登录、快捷命令 `aops` 与开启 2FA / 通道

1. 查看随机生成的初始管理员账号与密码：`aops pass`（或 `grep '^OPS_ADMIN_PASS=' deploy/.env`）；
2. 通过 HTTPS 打开控制台，输入账号密码并完成滑块拼图，**首次尚未绑定 2FA 时在 2FA 步骤留空直接点击下一步**；
3. 系统检测到尚未初始化短信/邮箱网关时，在服务器终端执行 `aops otp` 读取 6 位一次性首登引导码完成登录（登录成功后自动销毁；如后续误配短信/SMTP 或丢失 2FA，可执行 `aops recover` / `aops recover --reset-2fa` 应急恢复）；
4. 登录后在「系统设置」绑定真实手机号/邮箱、配置阿里云/腾讯云短信或 SMTP 邮箱并测试通过，再启用 TOTP 2FA 保护。

### 3. 配置中心端 HTTPS / WSS 证书与受控节点信任

进入「系统设置 → SSL 证书管理」（仅管理员可操作），按场景选择三模式之一：
- **推荐（ACME DNS-01 自动申请与续期）**：复用已授权可写的阿里云 DNS / 腾讯 DNSPod / Cloudflare 账户，支持常规域名与泛域名（禁止裸 IP、只读账户与越权域名），明确同意 Let's Encrypt 服务条款后自动写入并按记录 ID 清理 TXT 记录，原子部署至共享 `./ssl` 卷并平滑重载验证 Nginx（失败自动回滚）；
- **上传自定义 PEM 证书链**：校验完整证书链、私钥匹配、ServerAuth 用途、有效期与目标主机名，非法上传不影响现有证书，支持一键回滚历史版本；
- **自签引导证书（无域名或内网测试）**：在控制台下载公开证书 `center-ca.crt`（不含私钥）或复制 SHA-256 指纹，通过安全可信渠道分发至目标受控机，接入时使用 `--ca-cert /path/to/center-ca.crt` 或 `--cert-pin-sha256 <HEX>` 验证，**切勿跳过 TLS 校验**。

### 4. 在受控服务器上安全接入轻量 Agent（默认仅监控防锁死）

登录控制台 →「服务器节点」→「添加节点」，复制中心端签发的 15 分钟一次性注册命令在目标 Linux 服务器执行：

```bash
curl -fsSL https://ops.yourdomain.com/deploy/install-agent.sh | sudo bash -s -- \
  --server https://ops.yourdomain.com \
  --register-token <15分钟一次性注册凭据>
# 如使用自签中心证书，请附加经可信渠道分发的 CA：--ca-cert /path/to/center-ca.crt
```

- 安装脚本（[deploy/scripts/install-agent.sh](./deploy/scripts/install-agent.sh)）**默认强制校验** Linux ELF 魔数与 `.sha256` 摘要，缺失或不匹配均拒绝安装；随后原子核销一次性注册凭据，将长期节点凭据写入 `0600` 的 `/etc/ops-monitor/node.cred`（绝不写入 `systemd` 单元正文或进程参数）。
- **防锁死默认策略**：Agent 首次接入默认以**仅监控模式（`--firewall=false`）**启动，不会修改宿主机 `iptables`。确认心跳、WSS 断线重连正常并确认云厂商 VNC 救援控制台可用后，再显式添加 `--enable-firewall --emergency-ips <固定应急IP>` 启用防火墙门禁。

### 5. 中心端升级（强烈推荐零编译预构建镜像）

> **生产升级建议**：2核 2G / 4G 等中小规格云服务器请**优先使用零编译预构建镜像升级**（5 秒完成、几乎不占内存），避免在宿主机本地并发编译 Go + Vite 导致内存吃满卡死。

```bash
# 方式 1（强烈推荐）：零编译拉取官方多架构预构建镜像（自动备份 DB + 失败自动回滚）
cd /opt/aegisops
sudo bash deploy/upgrade-center.sh                # 升级至最新 latest 镜像
# 或指定版本：sudo bash deploy/upgrade-center.sh --image-tag v0.1.5

# 方式 2（离线/私有修改）：离线源码包升级（强制 SHA-256 校验 + 低内存串行构建）
sudo bash deploy/upgrade-center.sh --bundle /tmp/aegisops-src.tar.gz --sha256 <64位SHA256>
```

## 目录结构

```text
├── server/          # Go 中心端 API、WebSocket 调度、多数据库、告警与 PDF 邮件引擎
├── agent/           # Go 轻量主机 Agent（指标采集、iptables/TLS SNI/Nginx 门禁、只写备份、入侵巡检）
├── web/             # React + TypeScript + Tailwind + ECharts 运维监控控制台
├── deploy/          # Docker Compose、一键安装与随机密钥脚本、Nginx 门禁模板与 Agent 安装脚本
├── SECURITY.md      # 安全加固清单、备份安全边界与私密漏洞反馈方式
├── CONTRIBUTING.md  # 贡献流程、代码规范与测试要求
└── CHANGELOG.md     # 版本演进与变更记录
```

## 参与贡献（欢迎 Issue & PR）

我们非常欢迎社区开发者提交 **Issue**（问题反馈、功能建议）与 **Pull Request**（代码贡献、文档完善）：

- 提交 Bug 或功能需求：[新建 Issue](https://github.com/futuresnail/aegisops/issues/new/choose)
- 参与代码贡献：请先阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)，Fork 仓库后创建特性分支并提交 [Pull Request](https://github.com/futuresnail/aegisops/pulls)

## 开源许可与安全说明

- **社区版许可**：本项目自身源码基于 [GNU General Public License v3.0 (`GPL-3.0-only`)](./LICENSE) 发布，允许在遵守许可条款的前提下合规商用；内部自用及单纯网络交互一般不触发源码提供义务；对外分发受 GPL 覆盖的程序（含修改版）须依照条款提供对应源码。
- **第三方依赖与历史授权**：项目所引用的第三方开源组件均保留其各自原始许可证；历史已签署的书面授权不受本次许可调整影响。
- **待确认治理事项（正式公开前由公司法务/负责人核定）**：双授权代码权属核验、第三方依赖完整许可清单、贡献者许可协议（CLA / DCO 选择）以及商标与品牌使用规则尚待公司最终确认，本文不代签亦不构成额外法律承诺。
- **安全反馈**：安全漏洞反馈与生产加固清单请参阅 [SECURITY.md](./SECURITY.md)。
