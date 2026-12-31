# 更新日志 (CHANGELOG)

本文件记录 **AegisOps 海滩云卫** 的主要版本与里程碑变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [0.1.5] - 2027-01-01

### Added
- **多云对象存储备份池 & 防勒索四步审计**：支持配置多个 S3 兼容存储桶（COS/OSS/OBS/七牛/R2/S3/MinIO），支持一键连通性审计及「1.上传 / 2.读取 / 3.编辑 / 4.删除」手动分步实测；检测到 `DeleteObject` 权限触发红警，允许同名覆盖则黄色提醒开启云端版本控制。
- **远程文件树形穿梭框多选 + 类 `.gitignore` 忽略规则**：在「文件/文件夹」备份任务中支持通过 Agent WSS 免密直连或 SSH 密码/密钥懒加载远程目录树多选，支持目录/后缀快捷忽略与多行 `.gitignore` 规则并在文件树实时标注「已忽略」。
- **多路径备份、压缩计划与可视化 Cron 编辑器**：支持单个/多个文件与目录混合备份，可选 `tar.gz` / `zip` / `tar.xz` / 不压缩直传及压缩级别，配套可视化 Cron 定时计划配置。
- **IP 访问记录分页 + 按天 Gzip 压缩归档与透明解压**：总览页 IP 访问记录支持翻页与最后访问时间展示；历史记录按天以 `.jsonl.gz` 高压缩比归档，查看历史时自动流式解压并合并分页。
- **访问方式记录 + 中文链路解读 + SVG 多跳网络拓扑图**：记录对方访问方式与 Gzip 压缩链路快照，在「历史归档」中可展开查看自然语言中文链路解读与交互式多跳网络访问拓扑。
- **服务器拓扑图升级**：修复右侧画布裁切并新增第 4 列「对象存储备份池」连线，支持 PNG 与 XMind JSON 导出。
- **三模式防火墙接管 + 节点互联 Mesh + 防自锁保护**：支持只读/部分接管/全部接管与原始防火墙自动备份还原，支持按节点勾选节点间互联与端口配置，内置中心端 WSS 防自锁规则。
- **零编译预构建镜像发布与升级**：新增 GitHub Actions 自动构建 `ghcr.io/futuresnail/aegisops-{server,web}` 多架构镜像，`upgrade-center.sh` 默认推荐零编译镜像升级（低内存串行构建作为兜底）。
- **社区协作模板**：新增 GitHub Issue 模板（Bug 报告 / 功能建议）与 Pull Request 模板，正式开放社区 Issue 与 PR。

## [0.1.0] - 2026-12-30

### Added
- **中心端升级面板与指定节点 Agent 滚动升级**：支持在「系统设置 → 系统与节点升级」勾选灰度/批量节点下发 `upgrade_agent`（仅从可信中心端拉取，强制校验 ELF 头与 SHA-256，启动探活失败自动回滚 `.bak`），以及零逃逸宿主机升级脚本 `deploy/upgrade-center.sh` 与宝塔风格 `aegisops` 短命令。
- **随机管理员账号与一键直下安装**：`deploy/init-secrets.sh` 自动生成随机初始管理员账号（`ops_*`）与 20 位强密码，安装完成直接输出入口卡片；`deploy/install-center.sh` 支持 `--bundle-url` + `--bundle-sha256` 压缩包直下校验安装。
- **通信与协议端口授权加固**：实现 WSS 双向流式上报（含 `metrics_ack` 与离线补报）、HTTPS 长轮询降级、逐节点执行回执（精确版本/类型/终态保护）、跨节点撤销追踪、公共 80/443 双端拦截、显式受保护端口交集、完整快照预写与回滚、备份上报事务与 `run_token` 幂等、以及真收码绑定 TOTP 2FA。
- **Agent 分发与安装全链路**：
  - `deploy/Dockerfile.web` 新增 Go 多阶段构建，自动编译 `ops-agent-linux-amd64`、`ops-agent-linux-arm64` 及对应 `.sha256` 校验文件并仅复制安装脚本与二进制至 Nginx 下载目录。
  - `deploy/nginx/center-dashboard.conf` 新增精确匹配 `/deploy/install-agent.sh`、阻断 `/deploy/` 其余路径（返回 `404`）与 `/downloads/` 静态分发路由（缺失返回 `404`，避免回退前端 HTML）。
  - `deploy/scripts/install-agent.sh` 新增 `curl -fsSL` 快速失败、Linux ELF 魔数校验、`SHA-256` 校验以及 `--download-only` / `--install-dir` / `--arch` 隔离测试参数。
  - 新增本地隔离测试套件 `web/tests/install_agent.test.mjs`，覆盖 HTTP 404、HTML 回退拦截、SHA-256 不匹配与正常 ELF 下载场景。
- **项目文档与合规完善**：
  - 新增根目录 `CONTRIBUTING.md` 与 `CHANGELOG.md`。
  - `README.md` 补充项目徽章、Mermaid 系统架构图、版本与获取方式及 `GPL-3.0-only` 许可边界说明（允许合规商用、内部自用及单纯网络交互一般不触发提供源码义务、分发受 GPL 覆盖的程序须按条款提供对应源码）。

### Changed
- **许可协议确立为 `GPL-3.0-only`**：社区版正式采用未经修改的 GNU General Public License v3.0（`GPL-3.0-only`），移除原 AGPL 远程网络交互源码要求与早期 Apache 草案表述；保留第三方开源组件各自原始许可及历史书面授权；企业版由河北海滩科技发展有限公司提供独立商业授权。
- **备份安全表述与实现对齐**：依据 `agent/internal/backup/backup.go` 实际实现，明确区分 `.tar.gz` 压缩、`SHA-256` 校验与 HTTPS 传输，移除未经实现的客户端备份加密与“绝对不可覆盖/彻底阻断”承诺，补充 `PutObject` 同名覆盖风险、存储桶版本控制 + WORM 前提、恢复验证要求及当前功能缺口说明。
- **安全披露渠道明确化**：更新 `SECURITY.md`，明确通过 `yanxue@haitansoft.com` 与 GitHub 仓库维护者 `@futuresnail` 私密受理安全漏洞反馈（不公开联系电话）。
- **安装命令同步**：统一 `server/internal/api/router.go`、`web/src/pages/NodesPage.tsx` 与文档中的 Agent 安装命令为 `curl -fsSL`。

### Fixed
- 替换根目录 `LICENSE` 为未经修改的官方 GNU GPL v3 原文，并同步统一 `README.md`、`CONTRIBUTING.md`、`docs/海滩云卫-产品定位与开源推广方案.md`、`web/package.json`、`web/package-lock.json` 与门户站点的 `GPL-3.0-only` 许可声明。

## [0.1.0-alpha] - 2026-12-29

### Added
- 初始构建多云零信任运维与安全监控大盘（Go 中心端 `server/`、轻量主机 `agent/`、React + TypeScript 控制台 `web/` 与 Docker 部署脚本 `deploy/`）。
- 支持三层防绕过登录（滑块拼图 + TOTP 2FA + 短信/邮箱验证码）、SQLite/PostgreSQL/MySQL 多数据库引擎、动态宽带一键放行与按应用邮件邀请链接、TLS SNI / 独立端口 DROP / Nginx 444 三模式隐身门禁、多云 DNS 与证书到期巡检、每日中文 PDF 邮件日报。
