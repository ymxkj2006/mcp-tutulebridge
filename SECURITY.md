# Security Policy

## 威胁模型 / Threat model

- **Bearer token = 桥的访问权。** Windows 上 DPAPI 按当前用户密封存储，
  其他平台 `0600` 文件。token 泄漏等于把项目目录（`power` 档位下含 shell）
  交给拿到它的人。不要把 token 贴到聊天、issue、截图或公开仓库。
- **Tailnet 通道信任整个 tailnet。** 开启后，tailnet 内任何设备/用户都能
  以当前档位调用桥，不需要 token。只在你信任 tailnet 成员时开启，
  档位保持 `standard` 或 `readonly`。
- **公网隧道（Funnel / Cloudflare / ngrok）是公网入口。** 任何人有地址
  就能连到登录面，Bearer token 是唯一屏障；公网请求被钳制在
  `standard` 档位以下，`power` 需本机面板单独确认解锁。
  不需要时关闭隧道。
- **面板只绑回环。** 非回环来源、非本机 Host 一律 404；隧道流量
  到不了面板与 token 显示接口。
- **文件边界。** 工具只访问所选项目根目录，拒绝软链/junction 与
  敏感文件（`.env`、`.ssh`、私钥、`auth.json`、token/账号类文件）。
  `run_command` 在 `standard` 下只有白名单程序且禁止链式/重定向；
  `power` 下是完整 shell，不沙箱。
- **写保护。** 覆盖写前自动快照（`.tutulebridge-checkpoints/`，
  保留 50 份），可回滚；面板有紧急暂停写入开关。

## 默认值

- 公网隧道默认关，Tailnet 通道默认关，档位默认 `standard`。
- 未选项目根目录桥不启动。
- 不做隐蔽自启；开机自启需用户显式开启（如后续版本提供）。

## 报告漏洞

请通过 GitHub 仓库的 Security Advisories 私下报告，不要开公开 issue
贴细节或 token。个人项目，尽力响应，无 SLA。

## 范围外

- Tailscale / ngrok / Cloudflare 客户端自身的安全问题请报给各厂商；
  本软件只从官方渠道下载并调用它们，不打包分发。
- 用户主动开启 `power` 并把 token 给第三方后的行为不在本项目控制内。
