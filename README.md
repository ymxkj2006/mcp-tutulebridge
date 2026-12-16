# Tutulebridge

把本机项目目录通过 MCP（Streamable HTTP，`/mcp`）暴露给你的 AI Agent 的本地桥。
单文件 Go 程序，双击运行，零安装。**默认无公网入口，默认只信 Tailscale。**

> English summary: Tutulebridge is a single-binary local MCP bridge. It exposes
> one project directory to MCP clients over loopback (Bearer token), your
> Tailscale tailnet (no token, tailnet sources only), or optional public
> tunnels (Tailscale Funnel / Cloudflare Quick & Named / ngrok) that always
> require the Bearer token and clamp to the `standard` security profile.
> Three security profiles (readonly / standard / power), checkpoint
> snapshots before writes, audit log, rate limiting. MIT licensed.

## 这个桥能做什么

云端 AI（Muse、ChatGPT 等支持 MCP 的客户端）本身摸不到你的电脑。
Tutulebridge 在本机开一个受控入口，让 AI 能在你划定的项目目录里
**读代码、改文件、跑命令、做构建**，像一个坐在你电脑前的助手，
但每一步都在档位、快照和审计的约束之下。

### 功能（13 个工具）

| 类别 | 工具 | 说明 |
| --- | --- | --- |
| 看 | `list_directory` / `read_file` / `read_chunk` / `file_info` | 列目录、读文件、分块读大文件、看文件信息 |
| 找 | `search_files` / `list_processes` | 按内容/文件名搜索、看本机进程 |
| 写 | `write_file` / `write_chunk` | 写文件、分块写大文件（写前自动快照） |
| 跑 | `run_command` | 跑命令（`standard` 档只允许白名单程序） |
| 后台任务 | `run_job` / `job_output` / `job_wait` / `job_kill` | 长任务后台跑、看输出、等完成、终止（`power` 档） |

配套能力：三档安全（`readonly` / `standard` / `power`，公网隧道
强制钳制在 `standard` 以下）、写前快照一键回滚（保留最近 50 份）、
工具调用审计日志、按来源限流、敏感文件拦截、输出自动脱敏、
隧道客户端一键官方下载（cloudflared / ngrok，含签名校验）、
本地管理面板（只绑 127.0.0.1）。

### 五种连接模式各自适合什么场景

| 模式 | 场景 |
| --- | --- |
| Tailnet 直连 | 自己的设备之间用，最安全：同一 tailnet 内直连，不要 token、无公网入口 |
| Tailscale Funnel | 要让云端 AI 连进来、又想要固定地址：装 Tailscale 登录即可，不要域名 |
| Cloudflare Quick | 临时用一次、零门槛：只要 cloudflared，不要账号不要域名，重启换地址 |
| Cloudflare Named | 长期正式用、自有域名：固定地址走自己的域名 |
| ngrok | 已有 ngrok 账号和预留域名：固定域名开箱即用 |

另有本机 Loopback 给本机 MCP 客户端直连。

### 典型使用场景

- **远程改代码、跑构建**：人在外面，云端 AI 通过桥读本机仓库、
  改代码、跑测试和构建，改坏了快照一键回滚。
- **真机调试**：AI 在你的真实机器上复现问题、看日志、验修复，
  而不是在云端沙箱里猜。
- **多台机器维护**：每台机器装一个桥，AI 分别连入排查配置、
  代理、服务状态；落点先验机器身份再动手。
- **AI 助手操作本机**：整理文件、批量处理资料、生成文档后
  直接写到本机指定目录。
- **只读巡检**：`readonly` 档让 AI 只看不动，适合先诊断再决定。

## 四种接入模式

| 模式 | 地址 | 需要什么 | 公网可达 | Token |
| --- | --- | --- | --- | --- |
| Tailnet 直连 | `http://<tailscale-ip>:49272/mcp` | 本机与客户端在同一 tailnet | 否 | 不需要（只接受 `100.64.0.0/10` 来源） |
| Tailscale Funnel | `https://<机器名>.<tailnet>.ts.net/mcp` | 装 Tailscale 并登录，后台开一次 Funnel 权限 | 是，固定地址 | 必须 |
| Cloudflare Quick | `https://<随机词>.trycloudflare.com/mcp` | 只要 cloudflared 客户端，不要账号不要域名 | 是，重启变址 | 必须 |
| Cloudflare Named | `https://<你的域名>/mcp` | Cloudflare 账号 + 自备域名 + Tunnel Token | 是，固定地址 | 必须 |
| ngrok | `https://<预留域名>/mcp` | ngrok 账号 + Authtoken + 预留域名 | 是，固定地址 | 必须 |

另有本机 Loopback `http://127.0.0.1:49271/mcp`（必须带 Bearer token），
给本机 MCP 客户端用。管理面板在 `http://127.0.0.1:49273/`，只绑回环地址。

怎么选：自己设备之间用 Tailnet 直连最安全；要让云端网页版 AI 连进来，
临时用 Cloudflare Quick，长期固定地址用 Funnel（不要域名）或 Named/ngrok。

## 下载与一键获取客户端

- Tutulebridge 本体：从本仓库 Releases 下载对应平台包，校验 SHA256 后双击运行。
  Windows 版是带窗口的 GUI；Linux/macOS 目前是 CLI 版（面板在浏览器打开）。
- 隧道客户端**不内嵌**在软件里（ngrok 为专有软件不可再分发，cloudflared
  体积大且版本更新快）。每个模式页都有「一键下载」按钮：从官方渠道下载到
  软件数据目录，校验大小/版本（ngrok 另验数字签名）后自动设好路径。
- 各模式页也都有官网与下载页链接按钮：Tailscale、ngrok、Cloudflare。

## 快速开始

1. 双击运行 Tutulebridge，窗口打开（关窗口即退出，停监听与隧道）。
2. 在总览页选项目根目录——未选根目录桥不启动，文件工具只在根目录内活动。
3. 选安全档位（默认 `standard`）。
4. 按需要的模式开启通道，在该模式页点「复制 MCP 地址」：
   公网模式复制内容包含地址 + `Authorization: Bearer <token>` 两行，
   直接粘贴到 MCP 客户端配置；Tailnet 模式只复制地址。
5. 客户端连接后先 `tools/list` 验证，再调用工具。

CLI：`tutulebridge up|open|stop|status|doctor|version`，无参双击走 GUI。

## 安全档位

| 档位 | 工具数 | 说明 |
| --- | --- | --- |
| `readonly` | 6 | 只读：list/read/search/list_processes/file_info/read_chunk |
| `standard`（默认） | 9 | + write_file/write_chunk，`run_command` 只允许白名单程序（git、rg、go、npm 等），禁止链式与重定向 |
| `power` | 13 | + 完整 shell 与后台任务（run_job/job_output/job_wait/job_kill），开启需面板二次确认 |

所有档位共同护栏：

- 文件工具限定在项目根目录内，软链/junction 一律拒绝，路径穿越拦截。
- 敏感文件拦截：`.env`、`.ssh`、私钥、`auth.json`、`*.pem`、token/账号类文件等。
- 写文件前自动快照到 `.tutulebridge-checkpoints/`（保留最近 50 份），面板一键回滚。
- 紧急「暂停写入」开关；按来源限流（429）；工具调用审计日志。
- 工具输出中的 token 形态字符串自动脱敏。
- 面板只绑 `127.0.0.1`，非回环来源一律 404，隧道请求进不了面板。
- 公网隧道请求强制 Bearer token，且档位钳制在 `standard` 以下；
  `power` 需在安全页单独确认解锁。

## Token 说明

- Bearer token 首次启动自动生成，Windows 上用 DPAPI 按当前用户密封存储，
  其他平台存 `0600` 权限文件；面板只显示尾号，复制按钮取全文。
- ngrok Authtoken、Cloudflare Named Token 同样密封存储，输入框旁眼睛按钮
  可在本机界面显示/隐藏明文；明文不进日志、不进审计、不经公网暴露。
- token 等同桥的访问权：不要贴到聊天、issue 或公开仓库里；怀疑泄漏就
  在面板轮换（或删除配置目录后重启生成新 token）。

## Tailscale Funnel 开通步骤

Funnel 是 tailnet 级权限，默认关，软件本身开不了，需管理员开通一次：

1. 方法一（推荐）：在 Tutulebridge 点「开启 Funnel」，报错里带一条专属链接
   `https://login.tailscale.com/f/funnel?node=<节点ID>`，浏览器打开并确认 Enable。
2. 方法二（手动 ACL）：打开 Tailscale 后台 Access Controls，左侧导航进
   「JSON editor」，在策略里合并加入：

   ```json
   "nodeAttrs": [
     { "target": ["autogroup:member"], "attr": ["funnel"] }
   ]
   ```

   保存后等几秒生效。`autogroup:member` 表示所有成员设备可开；
   只给单台可把 target 改成设备名、标签或邮箱。
3. 回 Tutulebridge 再点「开启 Funnel」，成功后地址为
   `https://<机器名>.<tailnet>.ts.net/mcp`。
4. 验证：浏览器打开该地址返回 401 即入口已通且受 token 保护。

## 构建

需要 Go 1.26+；Windows GUI 构建另需 Wails v2 依赖与 `rsrc`（嵌图标）。

```powershell
pwsh scripts/build.ps1   # 交叉构建 windows/linux/darwin + SHA256SUMS
go test ./internal/...
go vet ./...
```

`scripts/build.ps1` 会先跑 `node cmd/tutulebridge/frontend/sync.js`
把面板 UI 同步进 Wails 前端，再逐目标构建到 `dist/`。

## 威胁模型

先读 [SECURITY.md](SECURITY.md)。一句话：`power` 档位下能调用桥的人
等于以你的用户身份拿到 shell。Tailnet 通道信任整个 tailnet；
公网隧道下 Bearer token 是唯一屏障。默认不开公网、默认 `standard`，
不需要时关掉隧道与 Tailnet 通道。

## 许可

MIT，见 [LICENSE](LICENSE)。个人项目，无 SLA。
第三方客户端（Tailscale、ngrok、cloudflared）归各自厂商，软件只负责
从官方渠道下载与调用，不打包分发。

## 交流群

微信群「mcp bridge」，扫码加入：

![微信群二维码](docs/wechat-group.png)

二维码 7 天有效（本图至 2026 年 12 月 23 日前有效），过期请看仓库更新。
