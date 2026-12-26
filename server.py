#!/usr/bin/env python3
"""WorkBuddy sudo-authorizer MCP plugin.

Provides authorization decisions, desktop confirmation, command-bound tokens
and an audit trail for sudo-related commands. It never performs privilege
escalation itself and never modifies system sudo configuration.
"""

from __future__ import annotations

import fcntl
import hashlib
import html
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

SERVER_NAME = "sudo-authorizer"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

PLUGIN_DIR = Path(__file__).resolve().parent
STATE_DIR = Path(
    os.environ.get("SUDO_AUTHORIZER_STATE_DIR")
    or (Path.home() / ".local" / "state" / "sudo-authorizer")
).expanduser()
STATE_FILE = STATE_DIR / "state.json"
AUDIT_FILE = STATE_DIR / "audit.jsonl"

MAX_SESSION_MINUTES = 30
MAX_POPUP_TIMEOUT = 600

HIGH_RISK_PATTERNS: list[tuple[str, str]] = [
    (r"(^|\s)rm\s+(-\w*\s+)*(-rf|-fr|--recursive\s+--force|--force\s+--recursive)\s+(/|/\*|\$HOME|~)(\s|$)", "递归强制删除根目录或家目录"),
    (r"(^|\s)mkfs(\.|$)", "格式化磁盘分区"),
    (r"(^|\s)dd\s+", "底层块设备读写"),
    (r"(^|\s)(fdisk|parted|wipefs|shred)\s+", "磁盘分区或擦除"),
    (r"(^|\s)chmod\s+(-R\s+)?777\s+", "开放全局读写执行权限"),
    (r"(^|\s)chown\s+-R\s+.*\s+/(\s|$)", "递归更改根目录属主"),
    (r":\(\)\s*\{\s*:\|\:&", "fork 炸弹"),
    (r"(curl|wget)\b.*\|\s*(sh|bash|zsh)\b", "下载并直接执行远程脚本"),
    (r">\s*/etc/sudoers", "覆盖 sudoers 配置"),
    (r"(^|\s)(shutdown|reboot|poweroff|halt)\b", "关机或重启系统"),
]

MEDIUM_RISK_PATTERNS: list[tuple[str, str]] = [
    (r"(^|\s)(pacman|apt|apt-get|dnf|yum|apk|zypper)\s+", "包管理器变更"),
    (r"(^|\s)systemctl\s+", "管理系统服务"),
    (r"(^|\s)(useradd|userdel|usermod|passwd|groupadd|groupdel)\s+", "管理用户或用户组"),
    (r"(^|\s)(mount|umount)\s+", "挂载或卸载文件系统"),
    (r"(^|\s)(iptables|nft|ufw|firewall-cmd)\s+", "修改防火墙规则"),
    (r"/etc/|/usr/lib/systemd/|/etc/systemd/", "操作系统配置目录"),
    (r"(tee|echo|cat)\b.*>\s*", "重定向写入文件"),
    (r"(^|\s)visudo\b", "编辑 sudoers"),
]


def log(msg: str) -> None:
    print(f"[{SERVER_NAME}] {msg}", file=sys.stderr, flush=True)


SUDO_PREFIX_RE = re.compile(r"^\s*sudo\s+(?:-[A-Za-z]\S*\s+)*")


def canonical_command(command: str) -> str:
    return " ".join(command.strip().split())


def normalize_target_command(command: str) -> str:
    """Strip a leading sudo prefix (if any) while preserving shell quoting."""
    return canonical_command(SUDO_PREFIX_RE.sub("", command, count=1))


def command_hash(command: str) -> str:
    return hashlib.sha256(canonical_command(command).encode("utf-8")).hexdigest()[:16]


def analyze_risk(command: str) -> tuple[str, list[str]]:
    reasons: list[str] = []
    for pattern, desc in HIGH_RISK_PATTERNS:
        if re.search(pattern, command):
            reasons.append(f"高危: {desc}")
    if reasons:
        return "high", reasons
    for pattern, desc in MEDIUM_RISK_PATTERNS:
        if re.search(pattern, command):
            reasons.append(f"中危: {desc}")
    if reasons:
        return "medium", reasons
    return "low", ["常规只读或低影响命令（仍以弹窗展示的实际命令为准）"]


def _atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {"tokens": []}
    try:
        with STATE_FILE.open("r", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("tokens"), list):
            return {"tokens": []}
        return data
    except (OSError, json.JSONDecodeError):
        return {"tokens": []}


def save_state(state: dict[str, Any]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(STATE_FILE, json.dumps(state, ensure_ascii=False, indent=2) + "\n", 0o600)


def prune_tokens(state: dict[str, Any]) -> dict[str, Any]:
    now = time.time()
    state["tokens"] = [t for t in state.get("tokens", []) if t.get("expires_at", 0) > now]
    return state


def append_audit(event: dict[str, Any]) -> None:
    AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    record = {"ts": datetime.now().astimezone().isoformat(timespec="seconds"), **event}
    line = json.dumps(record, ensure_ascii=False) + "\n"
    fd = os.open(str(AUDIT_FILE), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(AUDIT_FILE, 0o600)
    except OSError:
        pass


def read_audit(limit: int) -> list[dict[str, Any]]:
    if not AUDIT_FILE.exists():
        return []
    try:
        lines = AUDIT_FILE.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def diagnose_environment() -> dict[str, Any]:
    info: dict[str, Any] = {}
    info["uid"] = os.getuid()
    info["sudo_binary"] = shutil_which("sudo")
    info["run0_binary"] = shutil_which("run0")
    info["zenity_binary"] = shutil_which("zenity")
    info["display"] = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")

    # no-new-privs check
    nnv = False
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
        if re.search(r"^NoNewPrivs:\s*1\b", status, re.M):
            nnv = True
    except OSError:
        pass
    try:
        capsh = subprocess.run(["capsh", "--print"], capture_output=True, text=True, timeout=3)
        if "no-new-privs=1" in (capsh.stdout + capsh.stderr):
            nnv = True
    except (OSError, subprocess.SubprocessError):
        pass
    info["no_new_privs"] = nnv

    sudo_conf = Path("/etc/sudo.conf")
    if sudo_conf.exists():
        st = sudo_conf.stat()
        info["sudo_conf_owner_uid"] = st.st_uid
        info["sudo_conf_owner_is_root"] = st.st_uid == 0
    else:
        info["sudo_conf_owner_is_root"] = False

    try:
        check = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=5)
        info["sudo_nopasswd_ok"] = check.returncode == 0
        info["sudo_nopasswd_detail"] = (check.stderr or "").strip().splitlines()[:2]
    except (OSError, subprocess.SubprocessError) as exc:
        info["sudo_nopasswd_ok"] = False
        info["sudo_nopasswd_detail"] = [str(exc)]

    info["popup_available"] = bool(info["zenity_binary"] and info["display"])
    info["state_dir"] = str(STATE_DIR)
    if nnv or not info.get("sudo_conf_owner_is_root"):
        info["sandbox_blocks_sudo"] = True
        info["conclusion"] = (
            "当前进程处于受限沙箱（no-new-privs 和/或 /etc/sudo.conf 属主非 root），"
            "沙箱内直接执行 sudo 必然失败，与是否输入密码无关。"
            "实际提权需要 WorkBuddy 通过 Bash 工具的 dangerouslyDisableSandbox=true 授权通道执行。"
        )
    else:
        info["sandbox_blocks_sudo"] = False
        info["conclusion"] = "当前环境未检测到 no-new-privs 限制，sudo 可能可用（仍取决于 sudoers 与密码）。"
    return info


def shutil_which(name: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def popup_confirm(command: str, reason: str, risk: str, reasons: list[str],
                  session_minutes: int, timeout: int) -> tuple[str, str]:
    """Return (decision, detail). decision in allow/deny/timeout/error."""
    zenity = shutil_which("zenity")
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if not zenity or not display:
        return "error", "未检测到 zenity 或图形显示环境（DISPLAY），无法弹出授权窗口。"

    risk_label = {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(risk, risk)
    duration = "仅本次命令有效" if session_minutes <= 0 else f"授权 {session_minutes} 分钟内有效"
    esc = html.escape
    text = (
        f"<b>WorkBuddy 请求执行 sudo 命令</b>\n\n"
        f"命令：<b>{esc(command)}</b>\n"
        f"风险：<b>{esc(risk_label)}</b> — {esc('；'.join(reasons))}\n"
        f"原因：{esc(reason or '未说明')}\n"
        f"时效：{esc(duration)}\n\n"
        f"点击「允许」仅表示同意授权；实际提权仍由 WorkBuddy 的授权通道完成。"
    )
    cmd = [
        zenity, "--question",
        "--title=WorkBuddy sudo 授权",
        f"--text={text}",
        "--ok-label=允许执行",
        "--cancel-label=拒绝",
        f"--timeout={timeout}",
    ]
    if risk == "high":
        cmd.insert(1, "--icon=warning")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5,
                              env={**os.environ, "DISPLAY": display})
    except subprocess.TimeoutExpired:
        return "timeout", f"授权窗口等待超过 {timeout} 秒，已自动拒绝。"
    except OSError as exc:
        return "error", f"调用授权窗口失败：{exc}"

    if proc.returncode == 0:
        return "allow", "用户在桌面弹窗中点击了「允许执行」。"
    if proc.returncode == 5:
        return "timeout", f"授权窗口等待超过 {timeout} 秒，已自动拒绝。"
    return "deny", "用户在桌面弹窗中点击了「拒绝」或关闭了窗口。"


def build_guidance(command: str, token: str, expires_at: float, env: dict[str, Any]) -> str:
    remaining = max(0, int(expires_at - time.time()))
    lines = [
        f"授权已通过。令牌 `{token}` 仅绑定命令 `{canonical_command(command)}`，"
        f"剩余有效期 {remaining} 秒。",
        "",
        "执行前建议调用 `sudo_token_check` 校验令牌与命令是否匹配。",
        "",
        "提权通道说明：",
    ]
    if env.get("sandbox_blocks_sudo"):
        lines.append("- 当前沙箱设置了 no-new-privs（或 /etc/sudo.conf 属主非 root），沙箱内直接运行 sudo 会失败。")
        lines.append("- 请由 WorkBuddy 使用 Bash 工具的 `dangerouslyDisableSandbox: true` 参数执行该命令，实际提权由 WorkBuddy 自身的授权确认完成。")
    else:
        lines.append("- 当前环境未检测到 no-new-privs 限制，可尝试常规执行 sudo 命令。")
    lines.append("- 本插件只负责授权决策、命令绑定与审计，不修改系统 sudo 配置，也不保存密码。")
    lines.append(f"- 建议命令：`sudo {canonical_command(command)}`（若已配置免密可用 `sudo -n ...`）。")
    if env.get("run0_binary"):
        lines.append(f"- 本机为 Arch Linux，也可使用 `run0 --pty {canonical_command(command)}` 交互式提权。")
    return "\n".join(lines)


def tool_sudo_diagnose(args: dict[str, Any]) -> str:
    env = diagnose_environment()
    lines = [
        "## sudo 环境诊断",
        f"- 当前 UID: {env['uid']}",
        f"- sudo: {env['sudo_binary'] or '未找到'}",
        f"- no-new-privs: {'是' if env['no_new_privs'] else '否'}",
        f"- /etc/sudo.conf 属主为 root: {'是' if env['sudo_conf_owner_is_root'] else '否'}",
        f"- sudo -n 免密可用: {'是' if env['sudo_nopasswd_ok'] else '否'}",
        f"- 桌面授权弹窗可用 (zenity + DISPLAY): {'是' if env['popup_available'] else '否'}",
        f"- 状态与审计目录: {env['state_dir']}",
        f"- DISPLAY: {env['display'] or '未设置'}",
        "",
        f"结论：{env['conclusion']}",
    ]
    return "\n".join(lines) + "\n\n```json\n" + json.dumps(env, ensure_ascii=False, indent=2) + "\n```", False


def tool_sudo_request(args: dict[str, Any]) -> tuple[str, bool]:
    command = str(args.get("command") or "").strip()
    if not command:
        return "错误：command 不能为空。", True
    if len(command) > 4000:
        return "错误：command 过长（上限 4000 字符）。", True

    reason = str(args.get("reason") or "").strip()[:500]
    try:
        session_minutes = int(args.get("session_minutes", 0))
    except (TypeError, ValueError):
        return "错误：session_minutes 必须是整数。", True
    session_minutes = max(0, min(session_minutes, MAX_SESSION_MINUTES))
    try:
        timeout = int(args.get("timeout", 120))
    except (TypeError, ValueError):
        return "错误：timeout 必须是整数。", True
    timeout = max(10, min(timeout, MAX_POPUP_TIMEOUT))

    canonical = normalize_target_command(command)
    risk, reasons = analyze_risk(canonical)
    decision, detail = popup_confirm(canonical, reason, risk, reasons, session_minutes, timeout)

    audit_base = {
        "event": decision,
        "command": canonical,
        "command_hash": command_hash(canonical),
        "reason": reason,
        "risk": risk,
        "risk_reasons": reasons,
        "session_minutes": session_minutes,
        "detail": detail,
    }
    if decision != "allow":
        append_audit(audit_base)
        return f"授权未通过（{decision}）：{detail}\n命令：{canonical}", False

    token = secrets.token_urlsafe(18)
    now = time.time()
    expires_at = now + (session_minutes * 60 if session_minutes > 0 else 300)
    state = prune_tokens(load_state())
    state["tokens"].append({
        "token": token,
        "command": canonical,
        "command_hash": command_hash(canonical),
        "risk": risk,
        "granted_at": now,
        "expires_at": expires_at,
        "single_use": session_minutes <= 0,
        "reason": reason,
    })
    save_state(state)
    append_audit({**audit_base, "token": token, "expires_at": expires_at})

    env = diagnose_environment()
    return build_guidance(canonical, token, expires_at, env), False


def tool_sudo_token_check(args: dict[str, Any]) -> tuple[str, bool]:
    token = str(args.get("token") or "").strip()
    command = str(args.get("command") or "").strip()
    if not token or not command:
        return "错误：token 和 command 均为必填。", True

    state = prune_tokens(load_state())
    matched = next((t for t in state["tokens"] if t.get("token") == token), None)
    if matched is None:
        save_state(state)
        return "校验失败：令牌不存在或已过期。", False
    target = normalize_target_command(command)
    if matched.get("command_hash") != command_hash(target):
        return (
            "校验失败：令牌与当前命令不匹配。\n"
            f"令牌绑定命令：{matched.get('command')}\n"
            f"待执行命令：{target}"
        ), False
    save_state(state)
    remaining = max(0, int(matched["expires_at"] - time.time()))
    return f"校验通过：令牌有效且与该命令匹配，剩余 {remaining} 秒。\n绑定命令：{matched.get('command')}", False


def tool_sudo_session_status(args: dict[str, Any]) -> tuple[str, bool]:
    state = prune_tokens(load_state())
    save_state(state)
    tokens = state["tokens"]
    if not tokens:
        return "当前没有有效的 sudo 授权令牌。", False
    lines = [f"当前有效授权 {len(tokens)} 条："]
    for t in tokens:
        remaining = max(0, int(t["expires_at"] - time.time()))
        lines.append(f"- [{t['risk']}] 剩余 {remaining}s | {t['command']} | token={t['token']}")
    return "\n".join(lines), False


def tool_sudo_revoke(args: dict[str, Any]) -> tuple[str, bool]:
    token = str(args.get("token") or "").strip()
    state = prune_tokens(load_state())
    before = len(state["tokens"])
    if token:
        state["tokens"] = [t for t in state["tokens"] if t.get("token") != token]
        target = token
    else:
        state["tokens"] = []
        target = "ALL"
    revoked = before - len(state["tokens"])
    save_state(state)
    append_audit({"event": "revoke", "target": target, "revoked_count": revoked})
    return f"已撤销 {revoked} 条授权令牌（范围：{target}）。", False


def tool_sudo_audit(args: dict[str, Any]) -> tuple[str, bool]:
    try:
        limit = int(args.get("limit", 20))
    except (TypeError, ValueError):
        return "错误：limit 必须是整数。", True
    limit = max(1, min(limit, 200))
    records = read_audit(limit)
    if not records:
        return "暂无审计记录。", False
    lines = [f"最近 {len(records)} 条授权审计记录："]
    for r in records:
        lines.append(
            f"- {r.get('ts')} [{r.get('event')}] [{r.get('risk', '-')}] "
            f"{r.get('command', r.get('target', ''))} — {r.get('detail', '')}"
        )
    return "\n".join(lines), False


TOOLS: list[dict[str, Any]] = [
    {
        "name": "sudo_diagnose",
        "description": "诊断当前 WorkBuddy 环境的 sudo 与沙箱限制（no-new-privs、sudo.conf 属主、免密状态、桌面弹窗可用性），并给出提权通道建议。当需要执行 sudo 命令或授权失败时先调用此工具。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sudo_request",
        "description": "针对一条具体的 sudo 命令请求用户授权：先进行风险分级，再弹出桌面确认窗口，用户点「允许」后返回与命令绑定的短期令牌及提权通道指引。拒绝或超时则中止。本工具不直接执行命令、不保存密码、不修改系统配置。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "需要 sudo 执行的完整命令（不含 sudo 前缀也可，会自动规范化）"},
                "reason": {"type": "string", "description": "向用户说明为何需要执行该命令"},
                "session_minutes": {"type": "integer", "description": "授权有效分钟数，0 表示仅本次（默认 0，上限 30）", "minimum": 0, "maximum": 30},
                "timeout": {"type": "integer", "description": "弹窗等待秒数，超时自动拒绝（默认 120）", "minimum": 10, "maximum": 600},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sudo_token_check",
        "description": "在执行前校验授权令牌是否存在、未过期，且与待执行命令完全一致，防止授权被复用到其他命令。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "sudo_request 返回的授权令牌"},
                "command": {"type": "string", "description": "即将实际执行的命令"},
            },
            "required": ["token", "command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sudo_session_status",
        "description": "查看当前仍然有效的 sudo 授权令牌及其绑定命令、风险等级和剩余有效期。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sudo_revoke",
        "description": "撤销授权令牌。提供 token 时仅撤销该条，不提供则撤销全部；用于任务结束或用户要求收权时。",
        "inputSchema": {
            "type": "object",
            "properties": {"token": {"type": "string", "description": "可选，指定要撤销的令牌"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "sudo_audit",
        "description": "查看授权审计日志（含允许、拒绝、超时、撤销事件），便于追溯哪些 sudo 命令被批准过。",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "description": "返回条数，默认 20，上限 200", "minimum": 1, "maximum": 200}},
            "additionalProperties": False,
        },
    },
]

TOOL_IMPL = {
    "sudo_diagnose": tool_sudo_diagnose,
    "sudo_request": tool_sudo_request,
    "sudo_token_check": tool_sudo_token_check,
    "sudo_session_status": tool_sudo_session_status,
    "sudo_revoke": tool_sudo_revoke,
    "sudo_audit": tool_sudo_audit,
}


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        impl = TOOL_IMPL.get(name)
        if impl is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"未知工具：{name}"}], "isError": True},
            }
        try:
            text, is_error = impl(arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
            }
        except Exception as exc:  # noqa: BLE001
            log(f"tool {name} failed: {exc}")
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": f"工具执行异常：{exc}"}], "isError": True},
            }
    if req_id is not None:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }
    return None


def main() -> None:
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            log(f"invalid JSON: {exc}")
            continue
        if not isinstance(msg, dict):
            continue
        response = handle_request(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
