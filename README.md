# sudo-authorizer

WorkBuddy 的 sudo 授权辅助 MCP 插件：把「要不要提权」从命令执行中拆出来，变成一次可见、与命令绑定、可追溯的用户授权决策。

插件**只做授权决策、命令绑定与审计**，不直接执行命令、不保存密码、不修改系统 sudo 配置；真正的提权仍由 WorkBuddy 自身的授权通道完成。

## 为什么需要它

在受限沙箱环境中（例如 WorkBuddy 的 Bash 工具），进程可能带有 `NoNewPrivs=1`，且 `/etc/sudo.conf` 的属主不是 root。此时在沙箱内运行 `sudo` 会被内核直接拒绝，与密码是否正确无关：

```
sudo: /etc/sudo.conf is owned by uid 65534, should be 0
sudo: The "no new privileges" flag is set, which prevents sudo from running as root.
```

这个插件把流程拆成三层：

1. **受限沙箱**：`sudo` 无法提权，只能发起授权请求。
2. **用户态 MCP 插件**（本插件，无需 root）：风险分级 → 桌面弹窗确认 → 签发与命令绑定的短期令牌 → 写审计日志。
3. **提权通道**：由 WorkBuddy 使用 `dangerouslyDisableSandbox: true` 执行，或在 Arch Linux 上用 `run0 --pty` 交互式提权。

通信基于标准 MCP（stdio + JSON-RPC 2.0），通过 `~/.workbuddy/mcp.json` 接入，不侵入 WorkBuddy 内部。

## 功能特性

- **风险分级**：正则匹配高危（如 `rm -rf /`、`mkfs`、`dd`、`curl | bash`）、中危（包管理、系统服务、写 `/etc`）与低危命令，弹窗中显式提示。
- **桌面一键授权**：`zenity` 弹窗展示完整命令、原因、风险等级与授权时效；支持「允许 / 拒绝 / 超时自动拒绝」。
- **命令绑定令牌**：令牌与命令的 SHA-256 摘要绑定，并有有效期（默认 300 秒，可设会话授权最长 30 分钟），防止授权被挪用到其他命令。
- **审计日志**：`allow / deny / timeout / revoke` 事件写入 JSONL，权限 0600，`flock` 加锁 + 原子替换。
- **环境诊断**：一键检测 `no-new-privs`、`/etc/sudo.conf` 属主、免密状态与弹窗可用性。

## 依赖

- Python 3.10+（仅用标准库，无需 pip 安装）
- Linux 桌面环境：`zenity` + `DISPLAY`（或 `WAYLAND_DISPLAY`）
- WorkBuddy（支持自定义 MCP Server）

> 无图形桌面时弹窗会返回 `error`，不会静默放行。

## 安装与配置

### 1. 放置源码

将 `server.py` 放到任意固定目录，例如 `~/.workbuddy/plugins/sudo-authorizer/server.py`。

### 2. 配置 MCP

在用户级 `~/.workbuddy/mcp.json`（对所有项目生效）或项目级 `<项目目录>/.workbuddy/mcp.json` 中，把下列内容合并进 `mcpServers`：

```json
{
  "mcpServers": {
    "sudo-authorizer": {
      "type": "stdio",
      "command": "python3",
      "args": ["/home/你的用户名/.workbuddy/plugins/sudo-authorizer/server.py"],
      "env": {
        "SUDO_AUTHORIZER_STATE_DIR": "~/.local/state/sudo-authorizer"
      }
    }
  }
}
```

也可直接参考仓库中的 `mcp.example.json`。`command` 建议用绝对路径指向可用的 Python 解释器。

### 3. 启用

保存配置后，在 WorkBuddy 侧边栏「插件 → MCP 服务器」中确认 `sudo-authorizer` 状态为绿灯；若是自定义连接器，需在连接器管理页点击「信任」。写入配置不会自动生效。

### 环境变量

| 变量 | 说明 | 默认值 |
|---|---|---|
| `SUDO_AUTHORIZER_STATE_DIR` | 状态与审计日志目录 | `~/.local/state/sudo-authorizer` |

状态与审计文件（`state.json`、`audit.jsonl`）均在此目录下，权限 0600，不会污染仓库目录。

## 工具清单

| 工具 | 作用 |
|---|---|
| `sudo_diagnose` | 诊断 sudo / 沙箱限制与弹窗可用性，给出提权通道建议 |
| `sudo_request` | 风险分级 + 桌面弹窗授权，返回与命令绑定的短期令牌及执行指引 |
| `sudo_token_check` | 执行前校验令牌有效且命令完全匹配 |
| `sudo_session_status` | 查看当前有效授权及剩余时间 |
| `sudo_revoke` | 撤销指定或全部令牌 |
| `sudo_audit` | 查看授权审计日志 |

### 典型使用流程

1. WorkBuddy 需要执行 sudo 命令时，先调用 `sudo_diagnose` 确认环境。
2. 对具体命令调用 `sudo_request`，用户在弹窗中确认。
3. 授权通过后，用 `sudo_token_check` 校验令牌与待执行命令匹配。
4. 由 WorkBuddy 使用 `dangerouslyDisableSandbox: true` 执行提权命令（Arch 上也可 `run0 --pty`）。
5. 任务结束可调用 `sudo_revoke` 收权；`sudo_audit` 可追溯历史授权。

## 安全设计

- **权限分离**：插件运行在普通用户态，不提权、不存密码、不改 `/etc/sudoers`。
- **人在回路**：所有授权都经过可见的桌面弹窗，拒绝或超时即中止。
- **令牌绑定**：令牌与命令哈希绑定，过期自动清理（`sudo_token_check` / `sudo_session_status` / `sudo_revoke` 时裁剪）。
- **可追溯**：审计日志以 0600 权限追加，含时间、事件类型、命令、风险等级与原因。

### 已知局限

- 风险分级基于正则匹配，不是 shell 语义解析器；对 `sh -c '...'`、变量拼接等混淆写法可能无法识别真实意图。**最后一道安全边界始终是弹窗中展示的命令**。
- 令牌校验属于流程约束而非强制拦截：插件返回的是执行指引文本，模型理论上可以绕过 `sudo_token_check`。若需强约束，应把执行入口也收进插件。
- 依赖 Linux 桌面 `zenity`，不适用于无图形界面或 macOS / Windows 环境。

## 开发

```bash
python3 -m py_compile server.py
```

通过 stdio 发送 JSON-RPC 消息即可测试：

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python3 server.py
```

## 许可证

MIT，见 [LICENSE](LICENSE)。
