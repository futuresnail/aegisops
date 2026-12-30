# 贡献指南 (CONTRIBUTING)

感谢您关注 **AegisOps 海滩云卫**！当前仓库 [futuresnail/aegisops](https://github.com/futuresnail/aegisops) 处于私有开发与预开源准备阶段，欢迎已获授权的协作者按以下规范参与贡献。

## 1. 许可与贡献前提
- 本项目社区版采用 **GNU General Public License v3.0 (`GPL-3.0-only`)**，详见根目录 [LICENSE](./LICENSE)（允许合规商用，内部自用及单纯网络交互一般不触发源码提供义务，对外分发受 GPL 覆盖的程序须按条款提供对应源码）。
- 提交 Pull Request 或补丁即表示您确认所提交代码为您原创或拥有合法授权，并同意按本项目许可协议分发。
- 请勿在代码、提交历史、截图或文档中引入任何真实生产凭据、私钥、手机号、内网拓扑或未获授权的第三方版权素材。

## 2. 开发环境与目录约定
- **中心端后端 (`server/`)**：Go 1.22+
- **受控端节点 (`agent/`)**：Go 1.22+
- **控制台前端 (`web/`)**：Node.js 22+ / React 18 / TypeScript / Vite
- **部署与脚本 (`deploy/`)**：Docker Compose、Nginx 配置与 Bash 脚本

## 3. 提交前本地自检
请在提交前按改动范围执行对应验证：

```bash
# 1. 前端类型检查与生产构建
npm --prefix web run build

# 2. 前端与安装脚本隔离测试
node --experimental-strip-types --test web/tests/dns_modules.test.mjs
node --test web/tests/install_agent.test.mjs

# 3. Shell 脚本语法检查
bash -n deploy/scripts/install-agent.sh deploy/init-secrets.sh deploy/install-center.sh

# 4. 如本机已安装 Go，执行后端与 Agent 编译检查
(cd server && go test ./...)
(cd agent && go test ./...)
```

## 4. 安全漏洞上报
如发现安全漏洞，**请勿直接提交公开 Issue 或 PR**，请按 [SECURITY.md](./SECURITY.md) 的指引发送至 `yanxue@haitansoft.com` 或联系仓库维护者 `@futuresnail`。
