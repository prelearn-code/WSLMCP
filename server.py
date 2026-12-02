"""
WSL Ubuntu 本地控制 MCP 服务端 (wsl-ubuntu-mcp)
- 基于官方 mcp>=2.0.0 SDK (MCPServer)，原生支持 Streamable HTTP 与 stdio
- 默认端口 8766（避免与 Windows 只读 MCP 的 8765 冲突）
- 双层安全策略：目录白名单 + 敏感路径屏蔽 + 命令白名单(默认, shell=False 防注入) + 默认禁止写文件
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import os
import platform
import secrets
import shlex
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

# ---------------------------------------------------------------------------
# 默认配置
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# 配置加载与路径/命令安全校验
# ---------------------------------------------------------------------------

def load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        raise FileNotFoundError(
            f"未找到配置文件: {config_path}\n"
            "请先将 config.example.json 复制为 config.json，并在 allowed_dirs 中填写允许操作的 Ubuntu 目录。"
        )
    with config_path.open("r", encoding="utf-8-sig") as f:
        user_cfg = json.load(f)

    cfg = {**DEFAULT_CONFIG, **user_cfg}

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

    global RUNTIME_CONFIG, ALLOWED_ROOTS, EXCLUDED_DIRS_LOWER, EXCLUDED_FILE_PATTERNS
    RUNTIME_CONFIG = cfg
    ALLOWED_ROOTS = roots
    EXCLUDED_DIRS_LOWER = {d.lower() for d in cfg.get("excluded_dirs", [])}
    EXCLUDED_FILE_PATTERNS = list(cfg.get("excluded_file_patterns", []))
    return cfg


def _is_excluded_name(name: str, is_dir: bool) -> bool:
    if is_dir:
        return name.lower() in EXCLUDED_DIRS_LOWER
    lower = name.lower()
    return any(fnmatch.fnmatch(lower, pat.lower()) for pat in EXCLUDED_FILE_PATTERNS)


def _is_path_allowed(resolved: Path, must_exist: bool = True) -> bool:
    # 全局拦截敏感系统路径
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
                    if _is_excluded_name(part, is_dir=is_dir):
                        return False
                return True
        except ValueError:
            continue
    return False


def resolve_safe_path(raw_path: str, must_exist: bool = True) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("路径不能为空。")
    resolved = Path(os.path.expandvars(raw_path)).expanduser().resolve()
    if not _is_path_allowed(resolved, must_exist=must_exist):
        raise PermissionError(
            f"拒绝访问路径: {raw_path}（仅允许访问 config.json 中 allowed_dirs 内的非敏感路径）。"
        )
    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"路径不存在: {resolved}")
    return resolved


def _truncate(text: str) -> str:
    limit = int(RUNTIME_CONFIG.get("max_output_chars", 24000))
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n\n... [输出已截断，总长度 {len(text)} 字符]"


def _format_size(size_bytes: int) -> str:
    val = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{size_bytes} B"


def _format_mtime(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _select_roots(root: str) -> list[Path]:
    if not root or not root.strip():
        return [r for r in ALLOWED_ROOTS if r.exists()]
    p = resolve_safe_path(root)
    if not p.is_dir():
        raise ValueError(f"指定的 root 不是目录: {p}")
    return [p]


def _iter_safe_files(roots: list[Path]):
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if not _is_excluded_name(d, is_dir=True)]
            base = Path(dirpath)
            for fname in filenames:
                if _is_excluded_name(fname, is_dir=False):
                    continue
                fpath = base / fname
                try:
                    resolved = fpath.resolve()
                except OSError:
                    continue
                if _is_path_allowed(resolved):
                    yield resolved


# ---------------------------------------------------------------------------
# MCP 工具定义
# ---------------------------------------------------------------------------

mcp = MCPServer(
    name="WslDesk",
    title="WslDesk",
    description="安全受控地查看 WSL Ubuntu 系统状态、读写白名单项目文件、执行受控 Linux 命令，并可异步调度本地 agy / codex Agent。",
    instructions=(
        "这是一个运行在 WSL Ubuntu 中的受控本地助手。"
        "执行命令前请先确认工作目录位于 allowed_dirs 内；"
        "如需了解环境状态可调用 get_system_status，查找文件请用 list_directory / search_files / search_content；"
        "如需委派本地 agy 或 codex 执行较长任务或续聊，请先调用 get_agent_info 查看目录与模型，"
        "再用 start_agent_task 后台启动并用 get_agent_task 轮询结果。"
    ),
)


@mcp.tool()
def get_system_status() -> str:
    """获取 WSL Ubuntu 的系统信息、运行时间、内存与磁盘使用情况，以及 Docker 状态（如已安装）。"""
    sections = [
        f"系统: {platform.system()} {platform.release()} ({platform.machine()})",
        f"主机名: {platform.node()}",
        f"WSL 检测: {'是 (WSL)' if 'microsoft' in platform.release().lower() else '标准 Linux'}",
    ]
    for label, cmd in [
        ("运行时间与负载", ["uptime"]),
        ("内存使用", ["free", "-h"]),
        ("磁盘空间", ["df", "-h", "/"]),
    ]:
        if shutil.which(cmd[0]):
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if res.returncode == 0 and res.stdout.strip():
                sections.append(f"\n=== {label} ===\n{res.stdout.strip()}")

    if shutil.which("docker"):
        res = subprocess.run(
            ["docker", "ps", "--format", "table {{.Names}}\t{{.Status}}\t{{.Ports}}"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            sections.append(f"\n=== Docker 运行中容器 ===\n{res.stdout.strip() or '(无运行中容器)'}")
    return _truncate("\n".join(sections))


@mcp.tool()
def list_allowed_roots() -> str:
    """列出当前允许访问的 WSL Ubuntu 白名单目录及权限配置。"""
    lines = [
        f"命令模式: {RUNTIME_CONFIG.get('command_mode', 'allowlist')}",
        f"允许写文件: {'是' if RUNTIME_CONFIG.get('allow_write_files') else '否（纯只读）'}",
        "白名单目录：",
    ]
    for root in ALLOWED_ROOTS:
        status = "可用" if root.exists() else "目录不存在"
        lines.append(f"- {root} ({status})")
    return "\n".join(lines)


@mcp.tool()
def list_directory(path: str = "", max_depth: int = 2, max_entries: int = 100) -> str:
    """列出白名单目录中的文件和子目录。path 留空时列出所有白名单根目录。"""
    max_depth = max(1, min(max_depth, 5))
    max_entries = max(1, min(max_entries, 300))
    roots = _select_roots(path)
    lines: list[str] = []
    count = 0

    def walk(cur: Path, depth: int) -> None:
        nonlocal count
        if depth > max_depth or count >= max_entries:
            return
        try:
            entries = sorted(cur.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except PermissionError:
            lines.append(f"{'  ' * depth}[无权限] {cur}")
            return
        for entry in entries:
            if count >= max_entries:
                return
            is_dir = entry.is_dir()
            if _is_excluded_name(entry.name, is_dir=is_dir):
                continue
            indent = "  " * (depth - 1)
            if is_dir:
                lines.append(f"{indent}[DIR]  {entry.name}/")
                count += 1
                if depth < max_depth:
                    walk(entry, depth + 1)
            else:
                try:
                    st = entry.stat()
                    meta = f"{_format_size(st.st_size)}, {_format_mtime(st.st_mtime)}"
                except OSError:
                    meta = "无法读取属性"
                lines.append(f"{indent}[FILE] {entry.name} ({meta})")
                count += 1

    for r in roots:
        lines.append(f"=== {r} ===")
        walk(r, 1)

    if count >= max_entries:
        lines.append(f"\n... [已达到单次列举上限 {max_entries} 条]")
    return _truncate("\n".join(lines))


@mcp.tool()
def search_files(query: str, root: str = "", max_results: int = 50) -> str:
    """按文件名关键词或通配符（如 *.py、docker*）在白名单目录内搜索文件。"""
    if not query or not query.strip():
        raise ValueError("query 不能为空。")
    max_results = max(1, min(max_results, 100))
    roots = _select_roots(root)
    q_lower = query.strip().lower()
    use_glob = any(ch in q_lower for ch in ("*", "?", "["))

    matches: list[str] = []
    for fpath in _iter_safe_files(roots):
        name_lower = fpath.name.lower()
        if fnmatch.fnmatch(name_lower, q_lower) if use_glob else (q_lower in name_lower):
            try:
                st = fpath.stat()
                meta = f"{_format_size(st.st_size)} | {_format_mtime(st.st_mtime)}"
            except OSError:
                meta = ""
            matches.append(f"- {fpath} ({meta})")
            if len(matches) >= max_results:
                break

    if not matches:
        return f"未找到匹配 '{query}' 的文件。"
    return _truncate(f"共找到 {len(matches)} 个匹配文件：\n" + "\n".join(matches))


@mcp.tool()
def search_content(keyword: str, root: str = "", max_results: int = 25) -> str:
    """在白名单目录的文本与代码文件中全文搜索关键词（自动跳过敏感文件）。"""
    if not keyword or not keyword.strip():
        raise ValueError("keyword 不能为空。")
    max_results = max(1, min(max_results, 50))
    roots = _select_roots(root)
    kw_lower = keyword.strip().lower()
    max_bytes = int(RUNTIME_CONFIG.get("max_file_size_mb", 10)) * 1024 * 1024

    results: list[str] = []
    scanned = 0
    for fpath in _iter_safe_files(roots):
        try:
            if fpath.stat().st_size > max_bytes:
                continue
            raw = fpath.read_bytes()
            if b"\x00" in raw[:4096]:
                continue  # 跳过二进制文件
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        hits = []
        for idx, line in enumerate(text.splitlines(), start=1):
            if kw_lower in line.lower():
                hits.append(f"  L{idx}: {line.strip()[:220]}")
                if len(hits) >= 3:
                    break
        if hits:
            results.append(f"文件: {fpath}\n" + "\n".join(hits))
            if len(results) >= max_results:
                break

    if not results:
        return f"已扫描 {scanned} 个文本文件，未找到包含 '{keyword}' 的内容。"
    return _truncate(f"已扫描 {scanned} 个文本文件，命中 {len(results)} 个：\n\n" + "\n\n".join(results))


@mcp.tool()
def read_file(path: str, start_line: int = 1, max_lines: int = 200) -> str:
    """读取白名单内的文本/代码/配置文件，支持按行号分页。"""
    resolved = resolve_safe_path(path, must_exist=True)
    if resolved.is_dir():
        raise ValueError(f"目标是目录而非文件: {resolved}，请改用 list_directory。")
    size = resolved.stat().st_size
    max_bytes = int(RUNTIME_CONFIG.get("max_file_size_mb", 10)) * 1024 * 1024
    if size > max_bytes:
        raise ValueError(f"文件过大 ({_format_size(size)})，超过上限。")

    raw = resolved.read_bytes()
    if b"\x00" in raw[:4096]:
        raise ValueError("目标疑似二进制文件，无法作为文本读取。")

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    s = max(1, start_line)
    e = min(total, s + max(1, max_lines) - 1)
    body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1))
    header = f"文件: {resolved}\n总行数: {total} | 当前范围: 第 {s}-{e} 行\n\n"
    return _truncate(header + body)


@mcp.tool()
def write_file(path: str, content: str, mode: str = "overwrite") -> str:
    """向白名单内的文件写入内容（mode 支持 overwrite 或 append）。默认关闭，需在 config.json 开启 allow_write_files: true。"""
    if not RUNTIME_CONFIG.get("allow_write_files", False):
        raise PermissionError(
            "当前为安全只读文件模式（allow_write_files=false）。如需允许写入，请在 config.json 中将其改为 true 并重启服务。"
        )
    if mode not in ("overwrite", "append"):
        raise ValueError("mode 只能为 'overwrite' 或 'append'。")
    resolved = resolve_safe_path(path, must_exist=False)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    write_mode = "w" if mode == "overwrite" else "a"
    with resolved.open(write_mode, encoding="utf-8") as f:
        f.write(content)
    return f"已成功写入 ({mode}): {resolved}（{len(content)} 字符）"


@mcp.tool()
def run_command(command: str, cwd: str = "", timeout_sec: int = 30) -> str:
    """在 WSL Ubuntu 白名单工作目录中执行受控 Linux 命令。"""
    if not command or not command.strip():
        raise ValueError("command 不能为空。")

    cmd_str = command.strip()
    mode = str(RUNTIME_CONFIG.get("command_mode", "allowlist")).lower()
    timeout = max(1, min(timeout_sec, int(RUNTIME_CONFIG.get("command_timeout_sec", 30))))

    # 校验工作目录必须在白名单内
    if cwd and cwd.strip():
        work_dir = resolve_safe_path(cwd, must_exist=True)
        if not work_dir.is_dir():
            raise ValueError(f"cwd 不是目录: {work_dir}")
    else:
        work_dir = ALLOWED_ROOTS[0]
        if not work_dir.exists():
            raise FileNotFoundError(f"默认工作目录不存在: {work_dir}")

    if mode == "allowlist":
        # 严格禁止 shell 拼接/重定向字符，杜绝命令注入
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
        # 额外检查参数中是否触碰敏感路径
        for arg in argv[1:]:
            arg_low = arg.lower()
            if any(s in arg_low for s in ("/.ssh", "/etc/shadow", "id_rsa", "id_ed25519", ".env")):
                raise PermissionError(f"拒绝执行：参数 '{arg}' 涉及敏感路径或密钥文件。")

        res = subprocess.run(
            argv,
            cwd=str(work_dir),
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    elif mode == "denylist":
        cmd_low = cmd_str.lower()
        for pat in DANGEROUS_DENY_PATTERNS:
            if pat in cmd_low:
                raise PermissionError(f"命令命中高危拦截规则: '{pat}'")
        res = subprocess.run(
            cmd_str,
            cwd=str(work_dir),
            shell=True,
            executable="/bin/bash",
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    else:
        raise ValueError(f"不支持的 command_mode: {mode}（仅支持 allowlist 或 denylist）")

    parts = [
        f"工作目录: {work_dir}",
        f"命令: {cmd_str}",
        f"退出码: {res.returncode}",
    ]
    if res.stdout:
        parts.append(f"\n[STDOUT]\n{res.stdout.rstrip()}")
    if res.stderr:
        parts.append(f"\n[STDERR]\n{res.stderr.rstrip()}")
    if not res.stdout and not res.stderr:
        parts.append("\n(无输出)")
    return _truncate("\n".join(parts))


# ---------------------------------------------------------------------------
# 本地 Agent (agy / codex) 后台任务管理
# ---------------------------------------------------------------------------

AGENT_TASKS_DIR = Path(__file__).resolve().parent / ".agent_tasks"
AGENT_PROCS: dict[str, subprocess.Popen[Any]] = {}
AGENT_LOCK = threading.Lock()

AGY_MODE_FLAGS: dict[str, list[str]] = {
    "readonly": ["--mode", "plan"],
    "edit": ["--mode", "accept-edits"],
    "auto": ["--mode", "auto", "--dangerously-skip-permissions"],
}

CODEX_MODE_FLAGS: dict[str, list[str]] = {
    "readonly": ["-s", "read-only"],
    "edit": ["-s", "workspace-write", "--approve-for-me"],
    "auto": ["--dangerously-bypass-approvals-and-sandbox"],
}


def _resolve_agent_dir(raw_path: str) -> Path:
    """解析并校验 Agent 工作目录，支持绝对路径、~/路径以及按白名单根目录名简写（如 work/proj）。"""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        work_dir = ALLOWED_ROOTS[0]
        if not work_dir.exists():
            raise FileNotFoundError(f"默认工作目录不存在: {work_dir}")
        return work_dir

    candidate = cleaned
    if not cleaned.startswith(("/", "~", "$")):
        first_part = Path(cleaned).parts[0] if Path(cleaned).parts else ""
        for root in ALLOWED_ROOTS:
            if root.name == first_part:
                candidate = str(root.parent / cleaned)
                break

    resolved = resolve_safe_path(candidate, must_exist=True)
    if not resolved.is_dir():
        raise ValueError(f"指定路径不是目录: {resolved}")
    return resolved


def _find_agent_binary(agent: str) -> str:
    """定位本地 agy 或 codex 可执行文件。"""
    fallbacks = {
        "agy": ["/home/zsw/.local/bin/agy"],
        "codex": ["/home/zsw/.nvm/versions/node/v22.23.2/bin/codex"],
    }
    found = shutil.which(agent)
    if found:
        return found
    for cand in fallbacks.get(agent, []):
        if Path(cand).is_file() and os.access(cand, os.X_OK):
            return cand
    raise FileNotFoundError(f"未找到本地可执行文件 '{agent}'，请检查 PATH 或服务环境变量。")


def _read_codex_default_model() -> tuple[str, str]:
    cfg_path = Path.home() / ".codex" / "config.toml"
    model, effort = "", ""
    if not cfg_path.is_file():
        return model, effort
    try:
        for line in cfg_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                break
            if "=" in stripped:
                key, val = stripped.split("=", 1)
                k = key.strip()
                v = val.strip().strip('"').strip("'")
                if k == "model":
                    model = v
                elif k == "model_reasoning_effort":
                    effort = v
    except OSError:
        pass
    return model, effort


def _read_agy_models() -> tuple[str, list[str]]:
    default_model = ""
    settings_path = Path.home() / ".gemini" / "antigravity-cli" / "settings.json"
    if settings_path.is_file():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8"))
            default_model = str(data.get("model", ""))
        except (OSError, json.JSONDecodeError):
            pass

    models: list[str] = []
    try:
        agy_bin = _find_agent_binary("agy")
        res = subprocess.run([agy_bin, "models"], capture_output=True, text=True, timeout=15)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                clean = line.strip()
                if clean and not clean.startswith(("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "Fetching")):
                    models.append(clean)
    except Exception:
        pass
    return default_model, models


def _build_agent_command(
    agent: str,
    bin_path: str,
    prompt: str,
    work_dir: Path,
    extra_dirs: list[Path],
    session_id: str,
    model: str,
    effort: str,
    mode: str,
    last_msg_path: Path,
) -> tuple[list[str], bool]:
    """构造 agy 或 codex 的非交互命令行参数。返回 (argv, use_stdin_prompt)。"""
    if agent == "agy":
        argv = [bin_path, "--output-format", "json", *AGY_MODE_FLAGS[mode]]
        if model:
            argv += ["--model", model]
        if effort:
            argv += ["--effort", effort]
        seen_dirs: set[Path] = set()
        for d in [work_dir, *extra_dirs]:
            if d not in seen_dirs:
                seen_dirs.add(d)
                argv += ["--add-dir", str(d)]
        if session_id:
            argv += ["-r", session_id]
        argv.append(f"--print={prompt}")
        return argv, False

    common = ["--skip-git-repo-check", "--json", "-o", str(last_msg_path)]
    if model:
        common += ["-m", model]
    if effort:
        common += ["-c", f"model_reasoning_effort={json.dumps(effort)}"]

    if session_id:
        argv = [bin_path, "exec", "resume", *common]
        if mode == "auto":
            argv.append("--dangerously-bypass-approvals-and-sandbox")
        argv += [session_id, "-"]
        return argv, True

    argv = [bin_path, "exec", "-C", str(work_dir), *common]
    for d in extra_dirs:
        argv += ["--add-dir", str(d)]
    argv += CODEX_MODE_FLAGS[mode]
    argv.append("-")
    return argv, True


def _parse_agent_output(agent: str, task_dir: Path) -> dict[str, Any]:
    """解析 agy JSON 或 codex JSONL 输出，提取 session_id、回复正文和错误信息。"""
    stdout_path = task_dir / "stdout.log"
    last_msg_path = task_dir / "last_message.txt"
    stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.is_file() else ""

    parsed: dict[str, Any] = {"session_id": "", "response": "", "errors": [], "raw_tail": ""}
    if agent == "agy":
        stripped = stdout_text.strip()
        if stripped:
            try:
                data = json.loads(stripped)
                parsed["session_id"] = str(data.get("conversation_id", ""))
                parsed["response"] = str(data.get("response", ""))
                if data.get("status") and data.get("status") != "SUCCESS":
                    parsed["errors"].append(f"agy status={data.get('status')}")
                return parsed
            except json.JSONDecodeError:
                pass
        parsed["raw_tail"] = "\n".join(stdout_text.splitlines()[-40:])
        return parsed

    messages: list[str] = []
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = evt.get("type", "")
        if etype == "thread.started" and evt.get("thread_id"):
            parsed["session_id"] = str(evt["thread_id"])
        elif etype == "item.completed":
            item = evt.get("item") or {}
            if item.get("type") == "agent_message" and item.get("text"):
                messages.append(str(item["text"]))
        elif etype in ("error", "turn.failed"):
            msg = evt.get("message") or (evt.get("error") or {}).get("message") or json.dumps(evt, ensure_ascii=False)
            parsed["errors"].append(str(msg))

    last_msg = last_msg_path.read_text(encoding="utf-8", errors="replace").strip() if last_msg_path.is_file() else ""
    parsed["response"] = last_msg or "\n\n".join(messages).strip()
    return parsed


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _refresh_task_meta(task_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"任务不存在: {task_dir.name}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    task_id = str(meta["task_id"])
    agent = str(meta["agent"])

    with AGENT_LOCK:
        proc = AGENT_PROCS.get(task_id)
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                meta["returncode"] = rc
                meta["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if meta.get("status") != "stopped":
                    meta["status"] = "done" if rc == 0 else "failed"
                AGENT_PROCS.pop(task_id, None)
        elif meta.get("status") == "running":
            if not _pid_alive(int(meta.get("pid", 0))):
                meta["status"] = "finished_after_restart"
                meta["finished_at"] = meta.get("finished_at") or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    parsed = _parse_agent_output(agent, task_dir)
    if parsed["session_id"] and not meta.get("session_id"):
        meta["session_id"] = parsed["session_id"]
    if meta.get("status") == "finished_after_restart" and parsed["response"]:
        meta["status"] = "done"

    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta, parsed


@mcp.tool()
def get_agent_info() -> str:
    """查看本机可用的 CLI Agent（agy / codex）、可用模型、默认配置以及白名单工作目录。"""
    lines = ["=== 可用本地 Agent ==="]
    for name in ("agy", "codex"):
        try:
            path = _find_agent_binary(name)
            lines.append(f"- {name}: 可用 ({path})")
        except FileNotFoundError as exc:
            lines.append(f"- {name}: 不可用 ({exc})")

    agy_default, agy_models = _read_agy_models()
    codex_default, codex_effort = _read_codex_default_model()

    lines.append("\n=== 模型配置 ===")
    lines.append(f"- agy 默认模型: {agy_default or '(按本机 settings.json)'}")
    if agy_models:
        lines.append("  agy 可选模型:")
        for m in agy_models:
            lines.append(f"    * {m}")
    codex_label = codex_default or "(按 ~/.codex/config.toml)"
    if codex_effort:
        codex_label = f"{codex_label} (reasoning_effort: {codex_effort})"
    lines.append(f"- codex 默认模型: {codex_label}")
    lines.append("  说明: 调用 start_agent_task 时 model 留空即使用上述默认模型。")

    lines.append("\n=== 可选执行模式 (mode) ===")
    lines.append("- auto（默认）: 允许按指令直接读写文件与执行工具/命令（非交互免确认）")
    lines.append("- edit: 偏编辑模式（agy 使用 accept-edits，codex 使用 workspace-write + approve-for-me）")
    lines.append("- readonly: 只读规划/分析（agy 使用 plan，codex 使用 read-only）")

    lines.append("\n=== 允许的工作目录 (cwd / add_dirs) ===")
    for root in ALLOWED_ROOTS:
        lines.append(f"- {root} ({'可用' if root.exists() else '不存在'})")
    return _truncate("\n".join(lines))


@mcp.tool()
def start_agent_task(
    agent: str,
    prompt: str,
    cwd: str = "",
    session_id: str = "",
    model: str = "",
    effort: str = "",
    mode: str = "auto",
    add_dirs: list[str] | None = None,
) -> str:
    """在后台异步启动本地 agy 或 codex Agent 执行任务，并立即返回 task_id。

    参数:
    - agent: 'agy' 或 'codex'
    - prompt: 完整任务指令（支持多行）
    - cwd: 工作目录（必须在 allowed_dirs 内，支持如 /home/zsw/work/proj 或 work/proj；留空使用默认根目录）
    - session_id: 可选，传入历史 session_id 可在同一对话上下文中继续执行
    - model: 可选，留空使用本地默认模型
    - effort: 可选推理强度（如 low / medium / high / xhigh）
    - mode: 'auto'（默认，允许按指令执行工具）、'edit' 或 'readonly'
    - add_dirs: 可选附加白名单目录列表
    """
    agent_norm = (agent or "").strip().lower()
    if agent_norm not in ("agy", "codex"):
        raise ValueError("agent 仅支持 'agy' 或 'codex'。")
    if not prompt or not prompt.strip():
        raise ValueError("prompt 不能为空。")
    mode_norm = (mode or "auto").strip().lower()
    if mode_norm not in ("readonly", "edit", "auto"):
        raise ValueError("mode 仅支持 'auto'、'edit' 或 'readonly'。")

    work_dir = _resolve_agent_dir(cwd)
    extra_dirs = [_resolve_agent_dir(d) for d in (add_dirs or []) if str(d).strip()]
    bin_path = _find_agent_binary(agent_norm)

    task_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    task_dir = AGENT_TASKS_DIR / task_id
    task_dir.mkdir(parents=True, exist_ok=True)

    last_msg_path = task_dir / "last_message.txt"
    stdout_path = task_dir / "stdout.log"
    stderr_path = task_dir / "stderr.log"
    prompt_path = task_dir / "prompt.txt"
    prompt_path.write_text(prompt, encoding="utf-8")

    argv, use_stdin = _build_agent_command(
        agent=agent_norm,
        bin_path=bin_path,
        prompt=prompt,
        work_dir=work_dir,
        extra_dirs=extra_dirs,
        session_id=session_id.strip(),
        model=model.strip(),
        effort=effort.strip(),
        mode=mode_norm,
        last_msg_path=last_msg_path,
    )

    stdout_f = stdout_path.open("w", encoding="utf-8")
    stderr_f = stderr_path.open("w", encoding="utf-8")
    stdin_f = prompt_path.open("rb") if use_stdin else None
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(work_dir),
            stdin=stdin_f if stdin_f is not None else subprocess.DEVNULL,
            stdout=stdout_f,
            stderr=stderr_f,
            start_new_session=True,
        )
    finally:
        stdout_f.close()
        stderr_f.close()
        if stdin_f is not None:
            stdin_f.close()

    with AGENT_LOCK:
        AGENT_PROCS[task_id] = proc

    meta = {
        "task_id": task_id,
        "agent": agent_norm,
        "status": "running",
        "pid": proc.pid,
        "cwd": str(work_dir),
        "add_dirs": [str(d) for d in extra_dirs],
        "model": model.strip() or "(default)",
        "effort": effort.strip() or "(default)",
        "mode": mode_norm,
        "requested_session_id": session_id.strip(),
        "session_id": session_id.strip(),
        "prompt_preview": prompt.strip().replace("\n", " ")[:160],
        "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "finished_at": "",
        "returncode": None,
    }
    (task_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    return (
        f"已启动后台任务:\n"
        f"- task_id: {task_id}\n"
        f"- agent: {agent_norm} (pid={proc.pid})\n"
        f"- cwd: {work_dir}\n"
        f"- mode: {mode_norm} | model: {meta['model']}\n"
        f"- 续聊 session_id: {meta['session_id'] or '(待生成，完成后通过 get_agent_task 获取)'}\n"
        f"\n请稍后调用 get_agent_task(task_id='{task_id}') 查看执行进度与结果。"
    )


@mcp.tool()
def get_agent_task(task_id: str, tail_lines: int = 80) -> str:
    """查询后台 Agent 任务的最新状态、可续聊 session_id、最终答复及日志输出。"""
    clean_id = (task_id or "").strip()
    if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
        raise ValueError("无效的 task_id。")
    task_dir = AGENT_TASKS_DIR / clean_id
    meta, parsed = _refresh_task_meta(task_dir)

    lines = [
        f"task_id: {meta['task_id']}",
        f"agent: {meta['agent']} | status: {meta['status']} | returncode: {meta.get('returncode')}",
        f"cwd: {meta['cwd']} | mode: {meta['mode']} | model: {meta['model']}",
        f"created_at: {meta['created_at']} | finished_at: {meta.get('finished_at') or '(进行中)'}",
        f"session_id: {meta.get('session_id') or '(暂未产出)'}",
    ]
    if parsed["errors"]:
        lines.append("\n[错误信息]")
        lines.extend(f"- {e}" for e in parsed["errors"][:10])
    if parsed["response"]:
        lines.append(f"\n[Agent 回复]\n{parsed['response']}")
    elif parsed["raw_tail"]:
        lines.append(f"\n[STDOUT 尾部]\n{parsed['raw_tail']}")

    stderr_path = task_dir / "stderr.log"
    if stderr_path.is_file():
        stderr_lines = stderr_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if stderr_lines:
            n = max(1, min(tail_lines, 200))
            lines.append(f"\n[STDERR 最近 {min(n, len(stderr_lines))} 行]\n" + "\n".join(stderr_lines[-n:]))

    return _truncate("\n".join(lines))


@mcp.tool()
def list_agent_tasks(limit: int = 20) -> str:
    """列出最近的本地 Agent 后台任务及其 session_id（按时间倒序）。"""
    if not AGENT_TASKS_DIR.exists():
        return "暂无 Agent 任务记录。"
    limit = max(1, min(limit, 50))
    task_dirs = sorted((p for p in AGENT_TASKS_DIR.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True)
    if not task_dirs:
        return "暂无 Agent 任务记录。"

    lines = [f"共 {len(task_dirs)} 条记录（展示最近 {min(limit, len(task_dirs))} 条）："]
    for tdir in task_dirs[:limit]:
        try:
            meta, _ = _refresh_task_meta(tdir)
        except Exception as exc:
            lines.append(f"- {tdir.name}: 读取失败 ({exc})")
            continue
        lines.append(
            f"- {meta['task_id']} | {meta['agent']} | {meta['status']} | "
            f"session={meta.get('session_id') or '-'} | cwd={meta['cwd']} | {meta['prompt_preview']}"
        )
    return _truncate("\n".join(lines))


@mcp.tool()
def stop_agent_task(task_id: str) -> str:
    """终止正在运行的本地 Agent 后台任务。"""
    clean_id = (task_id or "").strip()
    if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
        raise ValueError("无效的 task_id。")
    task_dir = AGENT_TASKS_DIR / clean_id
    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"任务不存在: {clean_id}")

    with AGENT_LOCK:
        proc = AGENT_PROCS.get(clean_id)
        if proc is None or proc.poll() is not None:
            meta, _ = _refresh_task_meta(task_dir)
            return f"任务 {clean_id} 当前未在运行（状态: {meta['status']}）。"
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        AGENT_PROCS.pop(clean_id, None)

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["status"] = "stopped"
    meta["returncode"] = proc.returncode
    meta["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return f"已终止任务 {clean_id}。"


# ---------------------------------------------------------------------------
# 启动入口
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="WSL Ubuntu 本地控制 MCP 服务端")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent / "config.json"),
        help="配置文件路径（默认同目录 config.json）",
    )
    parser.add_argument(
        "--stdio",
        action="store_true",
        help="以本地 stdio 模式运行（适用于 Google Antigravity / Gemini CLI）",
    )
    args = parser.parse_args()

    cfg = load_config(Path(args.config))

    if args.stdio:
        mcp.run(transport="stdio")
        return

    host = str(cfg.get("host", "127.0.0.1"))
    port = int(cfg.get("port", 8766))
    secret_path = str(cfg.get("secret_path", "")).strip().strip("/")
    mcp_path = f"/mcp/{secret_path}" if secret_path else "/mcp"

    allowed_hosts = [h.strip() for h in cfg.get("allowed_hosts", []) if str(h).strip()]
    if allowed_hosts:
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed_hosts,
        )
    else:
        transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)

    print("=" * 68)
    print("  WSL Ubuntu 本地控制 MCP 服务端已启动 (Streamable HTTP / Stateless)")
    print("=" * 68)
    print(f"  本地地址:   http://{host}:{port}{mcp_path}")
    print(f"  白名单目录: {', '.join(str(r) for r in ALLOWED_ROOTS)}")
    print(f"  命令模式:   {cfg.get('command_mode')} | 允许写文件: {cfg.get('allow_write_files')}")
    print("-" * 68)
    print("  下一步（新开一个 WSL 终端运行 Cloudflare 临时隧道）：")
    print(f"    cloudflared tunnel --url http://{host}:{port}")
    print("")
    print("  隧道启动后，将生成的 https://xxxx.trycloudflare.com 拼上路径填入 Gemini：")
    print(f"    https://xxxx.trycloudflare.com{mcp_path}")
    print("=" * 68)

    mcp.run(
        transport="streamable-http",
        host=host,
        port=port,
        streamable_http_path=mcp_path,
        stateless_http=True,
        json_response=True,
        transport_security=transport_security,
    )


if __name__ == "__main__":
    main()
