"""配置加载、路径白名单校验与命令安全护栏。"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import secrets
import shlex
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


def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        raise FileNotFoundError(
            f"未找到配置文件: {config_path}\n"
            "请先将 config.example.json 复制为 config.json，并在 allowed_dirs 中填写允许操作的 Ubuntu 目录。"
        )
    with config_path.open("r", encoding="utf-8-sig") as f:
        user_cfg = json.load(f)

    cfg = {**DEFAULT_CONFIG, **user_cfg}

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
    return cfg


def is_excluded_name(name: str, is_dir: bool) -> bool:
    if is_dir:
        return name.lower() in EXCLUDED_DIRS_LOWER
    lower = name.lower()
    return any(fnmatch.fnmatch(lower, pat.lower()) for pat in EXCLUDED_FILE_PATTERNS)


def is_path_allowed(resolved: Path, must_exist: bool = True) -> bool:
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


def validate_command(command: str) -> tuple[str, list[str] | str]:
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
        return "allowlist", argv

    if mode == "denylist":
        cmd_low = cmd_str.lower()
        for pat in DANGEROUS_DENY_PATTERNS:
            if pat in cmd_low:
                raise PermissionError(f"命令命中高危拦截规则: '{pat}'")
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


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False
