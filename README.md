# sudo-authorizer

WorkBuddy 的 sudo 提权执行网关 MCP 插件：**桌面确认、密码输入、特权执行、审计记录全部收进一次原子 MCP 调用**，让「授权」和「执行」无法脱节。

插件通过 `sudo -S` 在自身进程内直接执行已确认的命令，密码仅存在于内存中，不落盘、不写入日志、不修改系统 sudo 配置。模型只需一次 `sudo_exec` 调用即可得到执行结果，没有机会「拿到授权却绕过令牌去跑别的命令」。

## 设计动机

早期版本把流程拆成「`sudo_request` 授权发令牌」和「模型自行执行命令」两步，存在两个致命问题：

1. 沙箱内 `sudo -n` 要密码、`run0` 因 polkit 无 agent 超时，用户点「允许」后**并没有真正获得提权能力**；
2. 令牌只是文本建议，模型可以跳过校验、直接用 `zenity --password | sudo -S` 完成安装——MCP 服务退化成一次「走过场」的确认。

现在改为执行网关架构：

```
sudo_exec(command, reason)
  ├─ 1. 风险分级（高 / 中 / 低）
  ├─ 2. zenity 确认弹窗（拒绝 / 超时 → 中止）
  ├─ 3. 检查 sudo 凭证缓存；无缓存则 zenity 密码框取密码（仅内存）
  ├─ 4. sudo -S / sudo -n 执行命令，捕获 stdout / stderr / 退出码
  └─ 5. 写审计日志（绝不记录密码），返回结果给模型
```

确认、取密码、执行位于同一进程、同一次调用内；授权即执行，不再有可被绕过的独立令牌。

## 依赖

- Python 3.10+（仅用标准库，无需 pip 安装）
- `sudo`（且当前用户被 sudoers 允许）
- Linux 桌面环境：`zenity` + `DISPLAY`（或 `WAYLAND_DISPLAY`）
- WorkBuddy（支持自定义 MCP Server）

> 无图形桌面、或 `NoNewPrivs=1` / `/etc/sudo.conf` 属主非 root 时，`sudo_exec` 会如实报错并中止，不会伪造授权或成功。可用 `sudo_diagnose` 预检。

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
| `SUDO_AUTHORIZER_STATE_DIR` | 审计日志目录 | `~/.local/state/sudo-authorizer` |

审计文件 `audit.jsonl` 位于此目录，权限 0600，不会污染仓库目录。

## 工具清单

| 工具 | 作用 |
|---|---|
| `sudo_diagnose` | 诊断 sudo / 沙箱限制、凭证缓存与弹窗可用性，判断 `sudo_exec` 是否可用 |
| `sudo_exec` | **核心入口**：原子完成「确认 → 取密码 → 执行 → 审计」，返回 stdout/stderr/退出码 |
| `sudo_session_status` | 查看 sudo 凭证缓存是否有效 |
| `sudo_revoke` | 执行 `sudo -k` 清除凭证缓存，下一次 `sudo_exec` 需重新确认与输密码 |
| `sudo_audit` | 查看审计日志（含确认、拒绝、超时、密码取消、执行结果、退出码、撤销） |
| `sudo_token_check` | 已废弃，保留仅为兼容旧调用 |

### 典型使用流程

1. WorkBuddy 需要执行 sudo 命令时，调用 `sudo_exec`，传入 `command` 和 `reason`。
2. 用户在桌面弹窗确认命令与风险；若凭证缓存无效，再输入 sudo 密码。
3. 插件直接执行命令，把 stdout / stderr / 退出码返回给 WorkBuddy。
4. 任务结束可调用 `sudo_revoke` 清除 sudo 凭证缓存；`sudo_audit` 可追溯历史执行。

`sudo_exec` 参数：`force_password`（忽略缓存强制输密码）、`confirm_timeout`（弹窗等待秒数，默认 120）、`exec_timeout`（执行超时秒数，默认 300，超时强杀进程组）。

## 安全设计

- **授权即执行**：确认、密码、执行在同一进程内完成，消除「授权与执行分离」带来的绕过面。
- **密码不落盘**：密码只经内存管道传给 `sudo -S`，不写入状态文件、审计日志或模型上下文；`execute_privileged` 结束后立即清空局部变量。
- **人在回路**：每条命令都独立弹窗确认，显示完整命令、风险等级与原因；拒绝或超时即中止。
- **凭证缓存可控**：sudo 自身的凭证缓存可让短时间内连续执行免于重复输密码（确认弹窗仍在）；`sudo_revoke` 调用 `sudo -k` 立即清除缓存。
- **可追溯**：审计日志以 0600 权限追加，`flock` 加锁 + 原子替换，含执行 ID、命令、风险、退出码与耗时，但不含密码。

### 已知局限

- 风险分级基于正则匹配，不是 shell 语义解析器；对 `sh -c '...'`、变量拼接等混淆写法可能无法识别真实意图。**最后一道安全边界始终是确认弹窗中展示的命令**。
- 命令通过 `sh -c` 执行，密码经 stdin 传给 `sudo -S`，因此命令的 stdin 为 EOF；极少见的需要交互式 stdin 的特权命令不适用。
- 依赖 Linux 桌面 `zenity`，不适用于无图形界面或 macOS / Windows 环境。
- 审计日志仅记录命令、退出码与耗时，不保存完整输出（输出可能含敏感信息）；需要输出时由 `sudo_exec` 直接返回给调用方。

## 开发

```bash
python3 -m py_compile server.py
```

通过 stdio 发送 JSON-RPC 消息即可测试工具注册与环境诊断：

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python3 server.py
```

## 许可证

MIT，见 [LICENSE](LICENSE)。
