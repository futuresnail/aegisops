# 更新日志 (CHANGELOG)

本文件记录 **AegisOps 海滩云卫** 的主要版本与里程碑变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### Added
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
