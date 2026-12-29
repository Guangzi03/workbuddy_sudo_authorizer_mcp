#!/usr/bin/env python3
"""WorkBuddy sudo-authorizer MCP plugin.

Acts as a privileged execution gateway: confirmation, password entry,
privileged execution and audit happen inside a single atomic MCP call, so
authorization cannot be detached from execution. The password lives only in
memory, is never written to disk or logs, and no system sudo configuration is
modified.
"""

from __future__ import annotations

import fcntl
import hashlib
import html
import json
import os
import re
import secrets
import signal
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

MAX_POPUP_TIMEOUT = 600
MAX_EXEC_TIMEOUT = 1800
MAX_OUTPUT_CHARS = 6000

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
            "无法通过 sudo 提权；此时 sudo_exec 会失败并如实报错，不会伪造授权。"
        )
    else:
        info["sandbox_blocks_sudo"] = False
        info["conclusion"] = (
            "当前进程未受 no-new-privs 限制且 /etc/sudo.conf 属主为 root，"
            "sudo_exec 可在插件进程内完成「确认 + 密码 + 执行 + 审计」闭环。"
            f"免密缓存：{'可用' if info['sudo_nopasswd_ok'] else '需要密码（将弹出 zenity 密码框）'}。"
        )
    return info


def shutil_which(name: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def popup_confirm(command: str, reason: str, risk: str, reasons: list[str],
                  timeout: int) -> tuple[str, str]:
    """Return (decision, detail). decision in allow/deny/timeout/error."""
    zenity = shutil_which("zenity")
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if not zenity or not display:
        return "error", "未检测到 zenity 或图形显示环境（DISPLAY），无法弹出授权窗口。"

    risk_label = {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(risk, risk)
    esc = html.escape
    text = (
        f"<b>WorkBuddy 请求以 root 权限执行命令</b>\n\n"
        f"命令：<b>{esc(command)}</b>\n"
        f"风险：<b>{esc(risk_label)}</b> — {esc('；'.join(reasons))}\n"
        f"原因：{esc(reason or '未说明')}\n\n"
        f"点「确认执行」后将要求输入 sudo 密码并由本插件直接执行该命令；"
        f"命令与执行结果会记入审计日志，密码不会被保存。"
    )
    cmd = [
        zenity, "--question",
        "--title=WorkBuddy sudo 执行确认",
        f"--text={text}",
        "--ok-label=确认执行",
        "--cancel-label=拒绝",
        f"--timeout={timeout}",
    ]
    if risk == "high":
        cmd.insert(1, "--icon=warning")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5,
                              env={**os.environ, "DISPLAY": display})
    except subprocess.TimeoutExpired:
        return "timeout", f"确认窗口等待超过 {timeout} 秒，已自动拒绝。"
    except OSError as exc:
        return "error", f"调用确认窗口失败：{exc}"

    if proc.returncode == 0:
        return "allow", "用户在桌面弹窗中点击了「确认执行」。"
    if proc.returncode == 5:
        return "timeout", f"确认窗口等待超过 {timeout} 秒，已自动拒绝。"
    return "deny", "用户在桌面弹窗中点击了「拒绝」或关闭了窗口。"


def prompt_password(timeout: int) -> tuple[str, str, str]:
    """Return (decision, password, detail). Password stays in memory only."""
    zenity = shutil_which("zenity")
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if not zenity or not display:
        return "error", "", "未检测到 zenity 或图形显示环境（DISPLAY），无法弹出密码框。"

    cmd = [
        zenity, "--password",
        "--title=sudo 密码",
        "--text=请输入当前用户的 sudo 密码以执行已确认的命令：",
        f"--timeout={timeout}",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5,
                              env={**os.environ, "DISPLAY": display})
    except subprocess.TimeoutExpired:
        return "timeout", "", f"密码框等待超过 {timeout} 秒，已取消执行。"
    except OSError as exc:
        return "error", "", f"调用密码框失败：{exc}"

    if proc.returncode == 5:
        return "timeout", "", f"密码框等待超过 {timeout} 秒，已取消执行。"
    if proc.returncode != 0:
        return "deny", "", "用户取消了密码输入，已取消执行。"
    password = proc.stdout.rstrip("\r\n")
    if not password:
        return "deny", "", "密码为空，已取消执行。"
    return "allow", password, "已通过桌面密码框获取密码（仅内存使用）。"


def execute_privileged(command: str, password: str, timeout: int,
                       use_cached: bool) -> dict[str, Any]:
    """Run command via sudo -S (or sudo -n if cached), return sanitized result."""
    if use_cached:
        argv = ["sudo", "-n", "-p", "", "--", "sh", "-c", command]
        stdin_data = None
    else:
        argv = ["sudo", "-S", "-p", "", "--", "sh", "-c", command]
        stdin_data = (password + "\n").encode("utf-8")

    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            out_b, err_b = proc.communicate(input=stdin_data, timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            return {
                "executed": False, "returncode": -1, "timed_out": True,
                "stdout": "", "stderr": f"命令执行超过 {timeout} 秒，已强制终止。",
                "elapsed": round(time.monotonic() - started, 2),
            }
        stdout = out_b.decode("utf-8", errors="replace") if out_b else ""
        stderr = err_b.decode("utf-8", errors="replace") if err_b else ""
        truncated = False
        if len(stdout) > MAX_OUTPUT_CHARS:
            stdout = stdout[:MAX_OUTPUT_CHARS] + "\n...[输出已截断]"
            truncated = True
        if len(stderr) > MAX_OUTPUT_CHARS:
            stderr = stderr[:MAX_OUTPUT_CHARS] + "\n...[输出已截断]"
            truncated = True
        return {
            "executed": True, "returncode": proc.returncode, "timed_out": False,
            "stdout": stdout, "stderr": stderr, "truncated": truncated,
            "elapsed": round(time.monotonic() - started, 2),
        }
    except OSError as exc:
        return {
            "executed": False, "returncode": -1, "timed_out": False,
            "stdout": "", "stderr": f"启动 sudo 失败：{exc}",
            "elapsed": round(time.monotonic() - started, 2),
        }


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


def tool_sudo_exec(args: dict[str, Any]) -> tuple[str, bool]:
    """Atomically confirm, obtain password, execute with sudo and audit."""
    command = str(args.get("command") or "").strip()
    if not command:
        return "错误：command 不能为空。", True
    if len(command) > 4000:
        return "错误：command 过长（上限 4000 字符）。", True

    reason = str(args.get("reason") or "").strip()[:500]
    try:
        confirm_timeout = int(args.get("confirm_timeout", 120))
        exec_timeout = int(args.get("exec_timeout", 300))
    except (TypeError, ValueError):
        return "错误：confirm_timeout / exec_timeout 必须是整数。", True
    confirm_timeout = max(10, min(confirm_timeout, MAX_POPUP_TIMEOUT))
    exec_timeout = max(1, min(exec_timeout, MAX_EXEC_TIMEOUT))
    force_password = bool(args.get("force_password", False))

    canonical = normalize_target_command(command)
    risk, reasons = analyze_risk(canonical)
    decision, detail = popup_confirm(canonical, reason, risk, reasons, confirm_timeout)

    audit_base = {
        "event": decision,
        "command": canonical,
        "command_hash": command_hash(canonical),
        "reason": reason,
        "risk": risk,
        "risk_reasons": reasons,
        "detail": detail,
    }
    if decision != "allow":
        append_audit(audit_base)
        return f"未执行（{decision}）：{detail}\n命令：{canonical}", False

    use_cached = False
    if not force_password:
        try:
            cached = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5)
            use_cached = cached.returncode == 0
        except (OSError, subprocess.SubprocessError):
            use_cached = False

    password = ""
    if not use_cached:
        p_decision, password, p_detail = prompt_password(confirm_timeout)
        if p_decision != "allow":
            append_audit({**audit_base, "event": f"password_{p_decision}", "detail": p_detail})
            return f"未执行（密码阶段 {p_decision}）：{p_detail}\n命令：{canonical}", False

    result = execute_privileged(canonical, password, exec_timeout, use_cached)
    password = ""  # drop from local scope as soon as possible
    exec_id = secrets.token_urlsafe(12)
    append_audit({
        **audit_base,
        "event": "exec" if result["executed"] else "exec_failed",
        "exec_id": exec_id,
        "returncode": result["returncode"],
        "timed_out": result["timed_out"],
        "elapsed": result["elapsed"],
        "used_cached_credential": use_cached,
        "detail": detail,
    })

    lines = [
        f"执行记录 `{exec_id}` | 退出码 {result['returncode']} | 耗时 {result['elapsed']}s",
        f"命令：`{canonical}`",
        f"密码来源：{'sudo 凭证缓存（免密）' if use_cached else '桌面密码框（仅内存，未落盘）'}",
    ]
    if result["stdout"].strip():
        lines.append("\n--- stdout ---\n" + result["stdout"].rstrip())
    if result["stderr"].strip():
        lines.append("\n--- stderr ---\n" + result["stderr"].rstrip())
    if result["timed_out"]:
        lines.append(f"\n注意：{result['stderr']}")
    return "\n".join(lines), not result["executed"]


def tool_sudo_token_check(args: dict[str, Any]) -> tuple[str, bool]:
    """Legacy helper kept for compatibility; new flow uses sudo_exec directly."""
    return (
        "该工具已废弃：授权与执行现由 sudo_exec 在一次原子调用内完成，"
        "不再签发可被绕过的独立令牌。请直接调用 sudo_exec。"
    ), False


def tool_sudo_session_status(args: dict[str, Any]) -> tuple[str, bool]:
    try:
        cached = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5)
        cache_ok = cached.returncode == 0
    except (OSError, subprocess.SubprocessError):
        cache_ok = False
    lines = [
        f"sudo 凭证缓存：{'有效（下次 sudo_exec 可直接执行，无需再输密码）' if cache_ok else '无效或已过期（下次 sudo_exec 将弹出密码框）'}",
        "授权模式：原子执行（每次 sudo_exec 独立弹窗确认，无长期令牌）",
    ]
    return "\n".join(lines), False


def tool_sudo_revoke(args: dict[str, Any]) -> tuple[str, bool]:
    """Invalidate sudo credential cache (sudo -k) and clear any legacy tokens."""
    state = prune_tokens(load_state())
    legacy = len(state["tokens"])
    state["tokens"] = []
    save_state(state)
    try:
        subprocess.run(["sudo", "-k"], capture_output=True, timeout=5)
        cache_cleared = True
    except (OSError, subprocess.SubprocessError):
        cache_cleared = False
    append_audit({"event": "revoke", "legacy_tokens_cleared": legacy, "sudo_cache_cleared": cache_cleared})
    return (
        f"已撤销：sudo 凭证缓存 {'已清除' if cache_cleared else '清除失败'}；"
        f"遗留令牌 {legacy} 条已清理。下一次 sudo_exec 将重新要求确认与密码。"
    ), False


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
        "description": "诊断当前环境的 sudo 与沙箱限制（no-new-privs、sudo.conf 属主、凭证缓存、桌面弹窗可用性），判断 sudo_exec 是否可用。执行 sudo 命令前建议先调用。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sudo_exec",
        "description": "以 root 权限执行一条命令的原子入口：风险分级 → 桌面弹窗确认 → 输入 sudo 密码（或复用凭证缓存）→ 直接执行 → 返回 stdout/stderr/退出码并写审计。确认、取密码与执行在同一进程内完成，无法绕过；密码仅内存使用、不落盘、不写入日志。用户拒绝或超时则中止。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "需要以 root 执行的完整命令（含管道/重定向等 shell 语法均可，不需要 sudo 前缀）"},
                "reason": {"type": "string", "description": "向用户说明为何需要执行该命令"},
                "force_password": {"type": "boolean", "description": "为 true 时忽略 sudo 凭证缓存，强制弹密码框（默认 false）"},
                "confirm_timeout": {"type": "integer", "description": "确认/密码弹窗等待秒数，超时自动拒绝（默认 120）", "minimum": 10, "maximum": 600},
                "exec_timeout": {"type": "integer", "description": "命令执行超时秒数，超时强杀进程组（默认 300，上限 1800）", "minimum": 1, "maximum": 1800},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sudo_token_check",
        "description": "已废弃：授权与执行现由 sudo_exec 原子完成，不再签发独立令牌。保留仅为兼容旧调用。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "command": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sudo_session_status",
        "description": "查看当前 sudo 凭证缓存是否有效，以及授权模式说明。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sudo_revoke",
        "description": "撤销提权状态：执行 sudo -k 清除凭证缓存并清理遗留令牌。任务结束或用户要求收权时调用，下一次 sudo_exec 将重新要求确认与密码。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "sudo_audit",
        "description": "查看执行与授权审计日志（含确认、拒绝、超时、密码取消、执行结果、退出码、撤销事件），不记录密码。",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "description": "返回条数，默认 20，上限 200", "minimum": 1, "maximum": 200}},
            "additionalProperties": False,
        },
    },
]

TOOL_IMPL = {
    "sudo_diagnose": tool_sudo_diagnose,
    "sudo_exec": tool_sudo_exec,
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
