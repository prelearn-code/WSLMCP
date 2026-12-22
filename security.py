"""配置加载、路径白名单校验与命令安全护栏。"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import re
import secrets
import shlex
import signal
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_CONFIG: dict[str, Any] = {
    "allowed_dirs": [],
    "host": "127.0.0.1",
    "port": 8766,
    "secret_path": "auto",
    "allowed_hosts": [],
    "allow_write_files": False,
    "command_mode": "allowlist",  # "allowlist"（推荐，最安全）或 "denylist"
    "allowed_commands": [
        "ls",
        "pwd",
        "whoami",
        "uname",
        "uptime",
        "df",
        "du",
        "free",
        "ps",
        "head",
        "tail",
        "wc",
        "cat",
        "find",
        "rg",
        "grep",
        "which",
        "git",
        "python3",
        "pip",
        "uv",
        "node",
        "npm",
        "docker",
        "systemctl",
        "journalctl",
    ],
    "blocked_subcommands": [
        "rm",
        "mkfs",
        "dd",
        "shutdown",
        "reboot",
        "poweroff",
        "halt",
        "passwd",
        "su",
        "sudo",
        "chmod",
        "chown",
        "kill",
        "killall",
        "pkill",
    ],
    "max_file_size_mb": 10,
    "max_output_chars": 24000,
    "command_timeout_sec": 30,
    "default_sync_wait_sec": 15,
    "max_job_runtime_sec": 1800,
    "max_concurrent_jobs": 5,
    "max_agent_runtime_sec": 7200,
    "max_concurrent_agents": 3,
    "agy_quota_warn_pct": 15,
    "search_timeout_sec": 12,
    "agent_binaries": {},
    "gmail_notify": {
        "enabled": False,
        "min_job_duration_sec": 30,
        "min_agent_duration_sec": 0,
        "notify_on_failure": True,
        "notify_on_stop": False,
        "proxy": "auto",
        "timeout_sec": 20,
        "retry_count": 3,
        "retry_delay_sec": 3,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 465,
        "sender": "",
        "app_password": "",
        "recipient": "",
        "recipients": {},
        "subject_prefix": "[WslDesk-Done]",
    },
    "excluded_dirs": [
        ".git",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".agent_tasks",
        ".jobs",
        ".sessions",
        "build",
        ".dsh-build",
        "target",
        "dist",
        "prefix",
        "upstream",
        ".cache",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    ],
    "excluded_file_patterns": [
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
        "*.p12",
        "*.pfx",
        "id_rsa",
        "id_ed25519",
        "authorized_keys",
        "*credentials*",
        "*secret*",
        "shadow",
    ],
}

SHELL_META_CHARS = (";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r")

DANGEROUS_DENY_PATTERNS = (
    "rm -rf /",
    "rm -fr /",
    "mkfs",
    "dd if=",
    ":(){",
    "shutdown",
    "reboot",
    "poweroff",
    "/etc/shadow",
    "/.ssh",
    "id_rsa",
    "id_ed25519",
    "| sh",
    "| bash",
)

RUNTIME_CONFIG: dict[str, Any] = {}
ALLOWED_ROOTS: list[Path] = []
EXCLUDED_DIRS_LOWER: set[str] = set()
EXCLUDED_FILE_PATTERNS: list[str] = []
PROTECTED_CONFIG_PATHS: set[Path] = {(BASE_DIR / "config.json").resolve()}


def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        raise FileNotFoundError(
            f"未找到配置文件: {config_path}\n"
            "请先将 config.example.json 复制为 config.json，并在 allowed_dirs 中填写允许操作的 Ubuntu 目录。"
        )
    with config_path.open("r", encoding="utf-8-sig") as f:
        user_cfg = json.load(f)

    cfg = {**DEFAULT_CONFIG, **user_cfg}

    # 合并嵌套配置块（gmail_notify / agent_binaries）
    merged_gmail = dict(DEFAULT_CONFIG["gmail_notify"])
    if isinstance(user_cfg.get("gmail_notify"), dict):
        merged_gmail.update(user_cfg["gmail_notify"])
    cfg["gmail_notify"] = merged_gmail

    merged_bins = dict(DEFAULT_CONFIG["agent_binaries"])
    if isinstance(user_cfg.get("agent_binaries"), dict):
        merged_bins.update(user_cfg["agent_binaries"])
    cfg["agent_binaries"] = merged_bins

    # 合并 excluded_dirs，确保内部运行目录始终被排除
    merged_excluded = list(DEFAULT_CONFIG["excluded_dirs"])
    for d in user_cfg.get("excluded_dirs", []):
        if d not in merged_excluded:
            merged_excluded.append(d)
    cfg["excluded_dirs"] = merged_excluded

    if cfg.get("secret_path") == "auto":
        cfg["secret_path"] = secrets.token_urlsafe(24)
        user_cfg["secret_path"] = cfg["secret_path"]
        with config_path.open("w", encoding="utf-8") as f:
            json.dump(user_cfg, f, ensure_ascii=False, indent=2)

    roots: list[Path] = []
    for raw in cfg.get("allowed_dirs", []):
        if not raw or not str(raw).strip():
            continue
        p = Path(os.path.expandvars(str(raw))).expanduser().resolve()
        roots.append(p)

    if not roots:
        raise ValueError("config.json 中的 allowed_dirs 为空，请至少配置一个允许访问的目录（如 ~/projects）。")

    RUNTIME_CONFIG.clear()
    RUNTIME_CONFIG.update(cfg)
    ALLOWED_ROOTS[:] = roots
    EXCLUDED_DIRS_LOWER.clear()
    EXCLUDED_DIRS_LOWER.update(d.lower() for d in cfg.get("excluded_dirs", []))
    EXCLUDED_FILE_PATTERNS[:] = list(cfg.get("excluded_file_patterns", []))
    PROTECTED_CONFIG_PATHS.clear()
    PROTECTED_CONFIG_PATHS.add((BASE_DIR / "config.json").resolve())
    PROTECTED_CONFIG_PATHS.add(config_path.resolve())
    return cfg


def is_excluded_name(name: str, is_dir: bool) -> bool:
    if is_dir:
        return name.lower() in EXCLUDED_DIRS_LOWER
    lower = name.lower()
    return any(fnmatch.fnmatch(lower, pat.lower()) for pat in EXCLUDED_FILE_PATTERNS)


def is_path_allowed(resolved: Path, must_exist: bool = True) -> bool:
    if resolved in PROTECTED_CONFIG_PATHS:
        return False
    resolved_str = str(resolved).lower()
    for sensitive in ("/.ssh", "/.gnupg", "/.aws", "/etc/shadow"):
        if sensitive in resolved_str:
            return False

    for root in ALLOWED_ROOTS:
        try:
            if resolved == root or resolved.is_relative_to(root):
                rel = resolved.relative_to(root)
                parts = rel.parts
                for i, part in enumerate(parts):
                    is_last = i == len(parts) - 1
                    is_dir = (resolved.is_dir() if (must_exist and resolved.exists()) else False) if is_last else True
                    if is_excluded_name(part, is_dir=is_dir):
                        return False
                return True
        except ValueError:
            continue
    return False


def resolve_safe_path(raw_path: str, must_exist: bool = True) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("路径不能为空。")
    resolved = Path(os.path.expandvars(raw_path)).expanduser().resolve()
    if not is_path_allowed(resolved, must_exist=must_exist):
        raise PermissionError(
            f"拒绝访问路径: {raw_path}（仅允许访问 config.json 中 allowed_dirs 内的非敏感路径）。"
        )
    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"路径不存在: {resolved}")
    return resolved


def resolve_work_dir(cwd: str) -> Path:
    if cwd and cwd.strip():
        work_dir = resolve_safe_path(cwd, must_exist=True)
        if not work_dir.is_dir():
            raise ValueError(f"cwd 不是目录: {work_dir}")
        return work_dir
    if not ALLOWED_ROOTS:
        raise ValueError("尚未加载 allowed_dirs 配置。")
    work_dir = ALLOWED_ROOTS[0]
    if not work_dir.exists():
        raise FileNotFoundError(f"默认工作目录不存在: {work_dir}")
    return work_dir


def _arg_references_protected_config(arg: str, work_dir: Path | None = None) -> bool:
    raw = (arg or "").strip().strip("'\"")
    if not raw or "config.json" not in raw.lower():
        return False
    if "wlsdesk/config.json" in raw.lower():
        return True
    try:
        expanded = Path(os.path.expandvars(raw)).expanduser()
        if not expanded.is_absolute() and work_dir is not None:
            expanded = work_dir / expanded
        resolved = expanded.resolve()
        if resolved in PROTECTED_CONFIG_PATHS:
            return True
    except OSError:
        pass
    return False


def validate_command(command: str, work_dir: Path | None = None) -> tuple[str, list[str] | str]:
    """校验命令安全性，返回 (mode, argv_or_cmd_str)。"""
    if not command or not command.strip():
        raise ValueError("command 不能为空。")

    cmd_str = command.strip()
    mode = str(RUNTIME_CONFIG.get("command_mode", "allowlist")).lower()

    if mode == "allowlist":
        for ch in SHELL_META_CHARS:
            if ch in cmd_str:
                raise PermissionError(
                    f"allowlist 安全模式下禁止包含 Shell 控制字符 '{ch}'，请拆分为单条明确命令。"
                )
        argv = shlex.split(cmd_str)
        if not argv:
            raise ValueError("解析命令失败。")
        prog = Path(argv[0]).name
        allowed = set(RUNTIME_CONFIG.get("allowed_commands", []))
        blocked = set(RUNTIME_CONFIG.get("blocked_subcommands", []))
        if prog in blocked or prog not in allowed:
            raise PermissionError(
                f"命令 '{prog}' 不在允许白名单内。当前允许的命令: {', '.join(sorted(allowed))}"
            )
        for arg in argv[1:]:
            arg_low = arg.lower()
            if any(s in arg_low for s in ("/.ssh", "/etc/shadow", "id_rsa", "id_ed25519", ".env")):
                raise PermissionError(f"拒绝执行：参数 '{arg}' 涉及敏感路径或密钥文件。")
            if _arg_references_protected_config(arg, work_dir=work_dir):
                raise PermissionError(f"拒绝执行：参数 '{arg}' 涉及受保护的服务配置文件。")
        return "allowlist", argv

    if mode == "denylist":
        cmd_low = cmd_str.lower()
        for pat in DANGEROUS_DENY_PATTERNS:
            if pat in cmd_low:
                raise PermissionError(f"命令命中高危拦截规则: '{pat}'")
        if "wlsdesk/config.json" in cmd_low:
            raise PermissionError("拒绝执行：命令涉及受保护的服务配置文件。")
        return "denylist", cmd_str

    raise ValueError(f"不支持的 command_mode: {mode}（仅支持 allowlist 或 denylist）")


def validate_safe_id(raw_id: str, label: str = "id") -> str:
    clean = (raw_id or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        raise ValueError(f"无效的 {label}。")
    return clean


def truncate(text: str) -> str:
    limit = int(RUNTIME_CONFIG.get("max_output_chars", 24000))
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n\n... [输出已截断，总长度 {len(text)} 字符]"


def format_size(size_bytes: int) -> str:
    val = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{size_bytes} B"


def format_mtime(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def select_roots(root: str) -> list[Path]:
    if not root or not root.strip():
        return [r for r in ALLOWED_ROOTS if r.exists()]
    p = resolve_safe_path(root)
    if not p.is_dir():
        raise ValueError(f"指定的 root 不是目录: {p}")
    return [p]


def iter_safe_files(roots: list[Path]):
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if not is_excluded_name(d, is_dir=True)]
            base = Path(dirpath)
            for fname in filenames:
                if is_excluded_name(fname, is_dir=False):
                    continue
                fpath = base / fname
                try:
                    resolved = fpath.resolve()
                except OSError:
                    continue
                if is_path_allowed(resolved):
                    yield resolved


def bytes_sha256_short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:12]


def write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """原子写入 JSON 文件，避免并发读取或中途崩溃导致文件损坏。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as tf:
            tf.write(raw)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def format_duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "-"
    try:
        total = max(0.0, float(seconds))
    except (TypeError, ValueError):
        return "-"
    if total < 60:
        return f"{total:.1f}s"
    mins, secs = divmod(int(round(total)), 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins}m {secs}s"


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # Linux 下排除已退出但尚未 wait 的僵尸进程 (Z)
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
            rparen = stat_text.rfind(")")
            if rparen != -1:
                fields = stat_text[rparen + 2 :].split()
                if fields and fields[0] == "Z":
                    return False
        except OSError:
            return False
    return True


def kill_process_group(pgid: int, grace_sec: float = 2.0) -> None:
    """优雅终止整个进程组（SIGTERM -> 宽限期 -> SIGKILL）。"""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        return

    deadline = time.monotonic() + max(0.2, grace_sec)
    while time.monotonic() < deadline:
        if not pid_alive(pgid):
            return
        time.sleep(0.1)

    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


_RESOURCE_LOCKS: dict[str, dict[str, Any]] = {}
_RESOURCE_LOCK_GUARD = threading.Lock()


def normalize_notify_tag(raw: str) -> str:
    return re.sub(r"[\r\n\[\]\"']+", "", (raw or "").strip())[:40].strip()


def normalize_note(raw: str) -> str:
    return (raw or "").strip()[:1000]


def normalize_resource_lock(raw: str) -> str:
    return re.sub(r"[\r\n]+", "", (raw or "").strip())[:80].strip()


def acquire_resource_lock(
    lock_name: str,
    *,
    owner_kind: str,
    owner_id: str,
    notify_tag: str = "",
    started_mono: float | None = None,
) -> None:
    """获取跨 Job/Agent 共享的轻量互斥锁；被占用时抛出 RuntimeError。"""
    clean = normalize_resource_lock(lock_name)
    if not clean:
        return
    with _RESOURCE_LOCK_GUARD:
        holder = _RESOURCE_LOCKS.get(clean)
        if holder is not None and holder.get("owner_id") != owner_id:
            elapsed = round(max(0.0, time.monotonic() - float(holder.get("started_mono", time.monotonic()))), 1)
            tag_str = holder.get("notify_tag") or "-"
            raise RuntimeError(
                f"资源锁 '{clean}' 已被运行中任务占用：{holder.get('owner_kind')}={holder.get('owner_id')} "
                f"| notify_tag={tag_str} | 已耗时={elapsed}s。请等待其结束、终止该任务或更换锁名。"
            )
        _RESOURCE_LOCKS[clean] = {
            "owner_kind": owner_kind,
            "owner_id": owner_id,
            "notify_tag": notify_tag,
            "started_mono": started_mono if started_mono is not None else time.monotonic(),
        }


def release_resource_lock(lock_name: str, owner_id: str) -> None:
    """释放由 owner_id 持有的互斥锁。"""
    clean = normalize_resource_lock(lock_name)
    if not clean:
        return
    with _RESOURCE_LOCK_GUARD:
        holder = _RESOURCE_LOCKS.get(clean)
        if holder is not None and holder.get("owner_id") == owner_id:
            _RESOURCE_LOCKS.pop(clean, None)
