"""本地 CLI Agent (agy / codex) 后台任务管理（含 Watcher、进度观测、进程组清理与完成通知）。"""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import notify
import security

AGENT_TASKS_DIR = security.BASE_DIR / ".agent_tasks"
AGENT_PROCS: dict[str, subprocess.Popen[Any]] = {}
AGENT_TIMERS: dict[str, threading.Timer] = {}
AGENT_EVENTS: dict[str, threading.Event] = {}
AGENT_START_MONO: dict[str, float] = {}
AGENT_FORCED_STATUS: dict[str, str] = {}
AGENT_LOCK = threading.Lock()

AGY_INLINE_PROMPT_LIMIT_BYTES = 60_000
AGY_INLINE_SCHEMA_LIMIT_BYTES = 32_000
AGY_QUOTA_CACHE_TTL_SEC = 120.0
_AGY_QUOTA_CACHE: dict[str, Any] = {"ts": 0.0, "groups": []}
_AGY_QUOTA_LOCK = threading.Lock()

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


def _now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _parse_created_duration(meta: dict[str, Any]) -> float | None:
    created = str(meta.get("created_at") or "").strip()
    if not created:
        return None
    try:
        dt = datetime.datetime.strptime(created, "%Y-%m-%d %H:%M:%S")
        return max(0.0, (datetime.datetime.now() - dt).total_seconds())
    except ValueError:
        return None


def _resolve_agent_dir(raw_path: str) -> Path:
    """解析并校验 Agent 工作目录，支持绝对路径、~/路径以及按白名单根目录名简写（如 work/proj）。"""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        work_dir = security.ALLOWED_ROOTS[0]
        if not work_dir.exists():
            raise FileNotFoundError(f"默认工作目录不存在: {work_dir}")
        return work_dir

    candidate = cleaned
    if not cleaned.startswith(("/", "~", "$")):
        first_part = Path(cleaned).parts[0] if Path(cleaned).parts else ""
        for root in security.ALLOWED_ROOTS:
            if root.name == first_part:
                candidate = str(root.parent / cleaned)
                break

    resolved = security.resolve_safe_path(candidate, must_exist=True)
    if not resolved.is_dir():
        raise ValueError(f"指定路径不是目录: {resolved}")
    return resolved


def _semver_key(name: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", name)
    return tuple(int(n) for n in nums) if nums else (0,)


def _find_nvm_binary(agent: str) -> str | None:
    nvm_base = Path.home() / ".nvm" / "versions" / "node"
    if not nvm_base.is_dir():
        return None
    candidates: list[tuple[tuple[int, ...], Path]] = []
    for node_dir in nvm_base.iterdir():
        if not node_dir.is_dir():
            continue
        bin_file = node_dir / "bin" / agent
        if bin_file.is_file() and os.access(bin_file, os.X_OK):
            candidates.append((_semver_key(node_dir.name), bin_file))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return str(candidates[0][1])


def _find_agent_binary(agent: str) -> str:
    # 1. config.json 显式配置优先
    configured_map = security.RUNTIME_CONFIG.get("agent_binaries") or {}
    configured = str(configured_map.get(agent, "")).strip() if isinstance(configured_map, dict) else ""
    if configured:
        cand = Path(os.path.expandvars(configured)).expanduser()
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)

    # 2. PATH 中的 Linux 原生可执行文件优先（跳过 WSL 混入的 /mnt/c/...）
    found = shutil.which(agent)
    if found and not found.startswith("/mnt/"):
        return found

    # 3. 本机常见路径 / 动态扫描 nvm 最新版本
    if agent == "codex":
        nvm_bin = _find_nvm_binary("codex")
        if nvm_bin:
            return nvm_bin
    elif agent == "agy":
        for cand in (Path.home() / ".local" / "bin" / "agy", Path("/home/zsw/.local/bin/agy")):
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)

    # 4. 兜底回退 PATH（含 /mnt/）
    if found:
        return found

    raise FileNotFoundError(f"未找到本地可执行文件 '{agent}'，请检查 PATH、nvm 或 config.json 的 agent_binaries。")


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
        res = subprocess.run(
            [agy_bin, "--output-format", "json", "models"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0 and res.stdout.strip():
            try:
                payload = json.loads(res.stdout.strip())
                items = ((payload.get("command") or {}).get("data") or {}).get("models") or []
                for item in items:
                    if isinstance(item, dict) and item.get("id"):
                        mid = str(item["id"]).strip()
                        label = str(item.get("label") or "").strip()
                        models.append(f"{mid} ({label})" if label and label != mid else mid)
            except json.JSONDecodeError:
                pass

        if not models:
            res_txt = subprocess.run([agy_bin, "models"], capture_output=True, text=True, timeout=15)
            if res_txt.returncode == 0:
                for line in res_txt.stdout.splitlines():
                    clean = line.strip()
                    if clean and not clean.startswith(
                        ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "Fetching")
                    ):
                        models.append(clean)
    except Exception:
        pass
    return default_model, models


def _fetch_agy_quota_groups(timeout_sec: float = 15.0, use_cache: bool = False) -> list[dict[str, Any]]:
    now = time.monotonic()
    if use_cache:
        with _AGY_QUOTA_LOCK:
            cached = _AGY_QUOTA_CACHE.get("groups")
            ts = float(_AGY_QUOTA_CACHE.get("ts") or 0.0)
            if cached and (now - ts) < AGY_QUOTA_CACHE_TTL_SEC:
                return list(cached)

    agy_bin = _find_agent_binary("agy")
    res = subprocess.run(
        [agy_bin, "usage", "--json"],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"查询 agy 配额失败 (rc={res.returncode}): {err or '(无输出)'}")

    raw = (res.stdout or "").strip()
    if not raw:
        raise RuntimeError("agy usage 未返回内容。")

    payload = json.loads(raw)
    groups = ((payload.get("command") or {}).get("data") or {}).get("groups") or []
    valid_groups = [g for g in groups if isinstance(g, dict)]
    with _AGY_QUOTA_LOCK:
        _AGY_QUOTA_CACHE["ts"] = time.monotonic()
        _AGY_QUOTA_CACHE["groups"] = valid_groups
    return list(valid_groups)


def _get_agy_quota_summary(
    warn_pct: float | None = None,
    timeout_sec: float = 10.0,
    use_cache: bool = True,
) -> tuple[str, list[str]]:
    """返回 (简短配额摘要, 低配额告警列表)。异常或超时时静默降级，不阻塞调用方。"""
    threshold = (
        float(warn_pct)
        if warn_pct is not None
        else float(security.RUNTIME_CONFIG.get("agy_quota_warn_pct", 15))
    )
    try:
        groups = _fetch_agy_quota_groups(timeout_sec=timeout_sec, use_cache=use_cache)
    except Exception:
        return "", []
    if not groups:
        return "", []

    parts: list[str] = []
    warnings: list[str] = []
    for grp in groups:
        gname = str(grp.get("name") or "Models")
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            frac = b.get("remaining_fraction")
            if not isinstance(frac, (int, float)):
                continue
            pct = round(float(frac) * 100, 1)
            win = str(b.get("window") or b.get("name") or b.get("id") or "quota")
            reset_time = str(b.get("reset_time") or "").strip()
            parts.append(f"{win}={pct}%")
            if pct <= threshold:
                level = "严重偏低" if pct <= 5.0 else "偏低"
                reset_note = f"，重置时间 {reset_time}" if reset_time else ""
                warnings.append(f"⚠️ [{gname}] {win} 配额{level}（仅剩 {pct}%{reset_note}）")
    return " | ".join(parts), warnings


def get_agent_usage() -> str:
    """查询本机 agy 账号配额余量与重置时间（无需启动对话）。"""
    groups = _fetch_agy_quota_groups(timeout_sec=15.0, use_cache=False)
    if not groups:
        return "agy usage 未返回配额分组数据。"

    warn_pct = float(security.RUNTIME_CONFIG.get("agy_quota_warn_pct", 15))
    lines = ["=== agy 账号配额余量 ==="]
    for grp in groups:
        gname = str(grp.get("name") or "Models")
        gdesc = str(grp.get("description") or "").strip()
        lines.append(f"\n[{gname}]" + (f" ({gdesc})" if gdesc else ""))
        for b in grp.get("buckets") or []:
            if not isinstance(b, dict):
                continue
            bname = str(b.get("name") or b.get("window") or b.get("id") or "Quota")
            frac = b.get("remaining_fraction")
            pct = round(float(frac) * 100, 1) if isinstance(frac, (int, float)) else None
            pct_str = f"{pct}%" if pct is not None else str(b.get("remaining", "?"))
            reset_time = str(b.get("reset_time") or "").strip()
            detail = f"- {bname}: 剩余 {pct_str}"
            if pct is not None and pct <= warn_pct:
                detail += " ⚠️"
            if reset_time:
                detail += f" | 重置时间: {reset_time}"
            lines.append(detail)
    return security.truncate("\n".join(lines))


def list_agy_conversations(limit: int = 20, sort: str = "recent") -> str:
    """列出本机 agy 已保存的历史对话（默认按最近修改倒序），便于传 session_id 续聊。"""
    sort_norm = (sort or "recent").strip().lower()
    if sort_norm == "age":
        sort_norm = "recent"
    if sort_norm not in ("recent", "oldest", "size"):
        raise ValueError("sort 仅支持 'recent'、'oldest' 或 'size'。")
    lim = max(1, min(int(limit), 100))

    agy_bin = _find_agent_binary("agy")
    if sort_norm in ("recent", "oldest"):
        cmd = [agy_bin, "conversations", "list", "--limit", "0", "--sort", "age"]
    else:
        cmd = [agy_bin, "conversations", "list", "--limit", str(lim), "--sort", "size"]

    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"查询 agy 历史对话失败 (rc={res.returncode}): {err or '(无输出)'}")

    raw_lines = [ln.rstrip() for ln in (res.stdout or "").splitlines()]
    if not raw_lines:
        return "暂无 agy 历史对话记录。"

    if sort_norm == "size":
        out = "\n".join(raw_lines)
        return security.truncate(
            out + "\n\n提示: 可将任意 ID 作为 session_id 传给 start_agent_task(agent='agy', session_id='<ID>', ...) 续聊。"
        )

    summary_line = ""
    header_line = ""
    row_lines: list[str] = []
    for ln in raw_lines:
        stripped = ln.strip()
        if not stripped:
            continue
        if stripped.startswith("Saved conversations:"):
            summary_line = stripped
        elif stripped.startswith("ID ") or stripped.startswith("ID\t"):
            header_line = ln
        elif stripped.startswith("Showing "):
            continue
        elif re.match(r"^[0-9a-fA-F-]{8,}\s+", stripped):
            row_lines.append(ln)

    if not row_lines:
        return security.truncate("\n".join(raw_lines))

    total = len(row_lines)
    ordered = list(reversed(row_lines)) if sort_norm == "recent" else row_lines
    shown = ordered[:lim]

    lines: list[str] = []
    if summary_line:
        lines.append(summary_line)
    if header_line:
        lines.append("")
        lines.append(header_line)
    lines.extend(shown)
    order_label = "最近修改倒序" if sort_norm == "recent" else "最早修改正序"
    lines.append(f"\nShowing {len(shown)} of {total} conversations ({order_label}).")
    lines.append("提示: 可将任意 ID 作为 session_id 传给 start_agent_task(agent='agy', session_id='<ID>', ...) 续聊。")
    return security.truncate("\n".join(lines))


def _prepare_agy_json_schema(raw_schema: str) -> tuple[str, str]:
    """校验并准备 agy --json-schema 参数。返回 (mode: 'inline'|'file', payload)。"""
    cleaned = (raw_schema or "").strip()
    if not cleaned:
        return "", ""
    if cleaned.startswith("{"):
        try:
            obj = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise ValueError(f"json_schema 不是合法的 JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError("json_schema 必须是 JSON 对象（dict）。")
        compact = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        return "inline", compact

    resolved = security.resolve_safe_path(cleaned, must_exist=True)
    if not resolved.is_file():
        raise ValueError(f"json_schema 路径不是文件: {resolved}")
    try:
        obj = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"读取或解析 json_schema 文件失败 ({resolved}): {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"json_schema 文件内容必须是 JSON 对象: {resolved}")
    return "file", str(resolved)


def _compute_agy_soft_timeout_sec(runtime_limit: int) -> int:
    """计算传给 agy --print-timeout 的软超时（预留收尾缓冲，避免直接被硬杀丢掉部分输出）。"""
    if runtime_limit > 60:
        return runtime_limit - 30
    return max(10, runtime_limit - 10)


def _build_agent_command(
    agent: str,
    bin_path: str,
    prompt: str,
    prompt_path: Path,
    work_dir: Path,
    extra_dirs: list[Path],
    session_id: str,
    model: str,
    effort: str,
    mode: str,
    last_msg_path: Path,
    soft_timeout_sec: int | None = None,
    sandbox: bool = False,
    disable_slash_commands: bool = False,
    json_schema: str = "",
) -> tuple[list[str], bool]:
    if agent == "agy":
        argv = [bin_path, "--output-format", "stream-json", *AGY_MODE_FLAGS[mode]]
        if sandbox:
            argv.append("--sandbox")
        if disable_slash_commands:
            argv.append("--disable-slash-commands")
        if soft_timeout_sec is not None and soft_timeout_sec > 0:
            argv += ["--print-timeout", f"{int(soft_timeout_sec)}s"]
        if json_schema:
            argv += ["--json-schema", json_schema]
        if model:
            argv += ["--model", model]
        if effort:
            argv += ["--effort", effort]

        effective_prompt = prompt
        dirs_to_add = [work_dir, *extra_dirs]
        if len(prompt.encode("utf-8")) > AGY_INLINE_PROMPT_LIMIT_BYTES:
            # 规避 Linux 单命令行参数 MAX_ARG_STRLEN (128KB) 限制
            dirs_to_add.append(prompt_path.parent)
            effective_prompt = (
                f"完整任务指令因长度超过命令行限制已保存在文件 {prompt_path} 中。"
                f"请先完整读取 {prompt_path}，然后严格按其中的要求执行并汇报结果。"
            )

        seen_dirs: set[Path] = set()
        for d in dirs_to_add:
            if d not in seen_dirs:
                seen_dirs.add(d)
                argv += ["--add-dir", str(d)]
        if session_id:
            argv += ["-r", session_id]
        argv.append(f"--print={effective_prompt}")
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


def _compact_one_line(text: str, limit: int = 130) -> str:
    s = " ".join((text or "").split())
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _summarize_codex_event(evt: dict[str, Any]) -> str | None:
    etype = str(evt.get("type", ""))
    if etype == "turn.started":
        return "turn.started"
    if etype == "turn.completed":
        usage = evt.get("usage") or {}
        in_tok = usage.get("input_tokens")
        out_tok = usage.get("output_tokens")
        if in_tok is not None or out_tok is not None:
            return f"turn.completed (in={in_tok}, out={out_tok})"
        return "turn.completed"

    if etype not in ("item.started", "item.completed"):
        return None
    item = evt.get("item") or {}
    itype = str(item.get("type", ""))

    if itype == "command_execution":
        cmd = _compact_one_line(str(item.get("command", "")), 100)
        if etype == "item.started":
            return f"[run] {cmd}"
        rc = item.get("exit_code")
        return f"[cmd rc={rc}] {cmd}"
    if itype == "file_change" and etype == "item.completed":
        changes = item.get("changes") or []
        paths = [str(c.get("path", "")) for c in changes if isinstance(c, dict) and c.get("path")]
        if paths:
            return f"[file_change] {', '.join(paths[:5])}"
        return "[file_change]"
    if itype == "mcp_tool_call":
        tool = item.get("tool") or item.get("name") or "mcp_tool"
        state = "start" if etype == "item.started" else "done"
        return f"[mcp:{state}] {tool}"
    if itype == "agent_message" and etype == "item.completed":
        txt = _compact_one_line(str(item.get("text", "")), 110)
        if txt:
            return f"[msg] {txt}"
    return None


def _extract_agy_result_fields(res: dict[str, Any], parsed: dict[str, Any], responses: list[str]) -> None:
    if res.get("conversation_id"):
        parsed["session_id"] = str(res["conversation_id"])
    if res.get("response"):
        responses.append(str(res["response"]))
    status = res.get("status")
    if status and status != "SUCCESS":
        parsed["errors"].append(f"agy status={status}")
    err = res.get("error")
    if err:
        err_msg = err.get("message") if isinstance(err, dict) else str(err)
        if err_msg:
            parsed["errors"].append(str(err_msg))
    usage = res.get("usage")
    if isinstance(usage, dict) and any(usage.get(k) for k in ("input_tokens", "output_tokens", "total_tokens", "thinking_tokens")):
        parsed["usage"] = usage
    num_turns = res.get("num_turns")
    if isinstance(num_turns, int) and num_turns >= 0:
        parsed["num_turns"] = num_turns


def _format_usage_line(usage: dict[str, Any], num_turns: int | None) -> str:
    parts: list[str] = []
    if num_turns is not None:
        parts.append(f"turns={num_turns}")
    for key, label in (
        ("input_tokens", "in"),
        ("output_tokens", "out"),
        ("thinking_tokens", "think"),
        ("cache_read_tokens", "cache"),
        ("total_tokens", "total"),
    ):
        val = usage.get(key)
        if isinstance(val, int) and val > 0:
            parts.append(f"{label}={val:,}")
    return " | ".join(parts)


def _summarize_agy_stream_event(evt: dict[str, Any]) -> str | None:
    ev_name = str(evt.get("event") or evt.get("type") or "").strip()
    if not ev_name:
        return None
    if ev_name.endswith("_delta") or ev_name in ("delta", "text", "thinking"):
        return None
    if ev_name == "init":
        init_obj = evt.get("init") if isinstance(evt.get("init"), dict) else {}
        model = str(init_obj.get("model") or "").strip()
        return f"[init] model={model}" if model else "[init]"
    if ev_name == "step_update":
        su = evt.get("step_update") if isinstance(evt.get("step_update"), dict) else {}
        step_type = str(su.get("step_type") or "step")
        state = str(su.get("state") or "").upper()
        # 跳过纯流式增量分片（ACTIVE agent_response 只带 text_delta）
        if state == "ACTIVE" and step_type == "agent_response" and ("text_delta" in su or "thinking_delta" in su):
            return None
        extra = ""
        for k in ("tool", "tool_name", "name", "command", "summary", "message"):
            v = su.get(k)
            if isinstance(v, str) and v.strip():
                extra = v.strip()
                break
            if isinstance(v, dict) and v.get("name"):
                extra = str(v["name"])
                break
        if state == "DONE" and isinstance(su.get("duration_seconds"), (int, float)):
            dur = f"{float(su['duration_seconds']):.1f}s"
            extra = f"{extra} ({dur})" if extra else dur
        label = f"[step:{step_type}:{state}]" if state else f"[step:{step_type}]"
        return _compact_one_line(f"{label} {extra}".strip(), 120)
    if ev_name == "command_result":
        cmd_name = (evt.get("command") or {}).get("name") or "command"
        return f"[cmd] {cmd_name}"
    if ev_name == "result":
        res = evt.get("result") if isinstance(evt.get("result"), dict) else evt
        st = res.get("status") or "done"
        turns = res.get("num_turns")
        suffix = f" (turns={turns})" if isinstance(turns, int) else ""
        return f"[result] status={st}{suffix}"
    detail = ""
    for k in ("tool", "name", "command", "message", "status", "step"):
        v = evt.get(k)
        if isinstance(v, str) and v.strip():
            detail = v.strip()
            break
        if isinstance(v, dict) and v.get("name"):
            detail = str(v["name"])
            break
    if detail:
        return _compact_one_line(f"[{ev_name}] {detail}", 120)
    return f"[{ev_name}]"


def _parse_agent_output(agent: str, task_dir: Path) -> dict[str, Any]:
    stdout_path = task_dir / "stdout.log"
    last_msg_path = task_dir / "last_message.txt"
    stderr_path = task_dir / "stderr.log"
    stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace") if stdout_path.is_file() else ""
    stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace") if stderr_path.is_file() else ""

    parsed: dict[str, Any] = {
        "session_id": "",
        "response": "",
        "errors": [],
        "progress_tail": [],
        "raw_tail": "",
        "usage": {},
        "num_turns": None,
    }
    if agent == "agy":
        stripped = stdout_text.strip()
        responses: list[str] = []
        if stripped:
            try:
                data = json.loads(stripped)
                if isinstance(data, dict) and "event" not in data:
                    _extract_agy_result_fields(data, parsed, responses)
                    parsed["response"] = "\n\n".join(responses).strip()
                    return parsed
            except json.JSONDecodeError:
                pass
            # 兼容 agy 1.6.x stream-json ({"event": ..., "result": {...}}) 及旧顶层 NDJSON 格式
            progress: list[str] = []
            saw_json = False
            for line in stripped.splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("AGY_ERROR"):
                    parsed["errors"].append(_compact_one_line(line, 240))
                    continue
                if not line.startswith("{"):
                    continue
                try:
                    evt = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(evt, dict):
                    continue
                saw_json = True
                ev_name = str(evt.get("event") or "")
                if ev_name == "result" and isinstance(evt.get("result"), dict):
                    _extract_agy_result_fields(evt["result"], parsed, responses)
                else:
                    if evt.get("conversation_id"):
                        parsed["session_id"] = str(evt["conversation_id"])
                    if evt.get("response"):
                        responses.append(str(evt["response"]))
                    if ev_name == "error" or evt.get("error"):
                        err_obj = evt.get("error") or evt.get("message") or evt
                        err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
                        if err_msg:
                            parsed["errors"].append(_compact_one_line(str(err_msg), 240))
                    if isinstance(evt.get("usage"), dict) and any(
                        evt["usage"].get(k) for k in ("input_tokens", "output_tokens", "total_tokens")
                    ):
                        parsed["usage"] = evt["usage"]
                    if isinstance(evt.get("num_turns"), int):
                        parsed["num_turns"] = evt["num_turns"]

                ev_summary = _summarize_agy_stream_event(evt)
                if ev_summary:
                    progress.append(ev_summary)

            if saw_json or responses or parsed["session_id"] or progress or parsed["errors"]:
                parsed["response"] = "\n\n".join(responses).strip()
                parsed["progress_tail"] = progress[-8:]
                if not parsed["response"] and not saw_json:
                    parsed["raw_tail"] = "\n".join(stdout_text.splitlines()[-40:])
                return parsed

        # 从 stderr 补抓 AGY_ERROR / conversation not found / print-timeout 等关键诊断
        for sline in stderr_text.splitlines():
            sc = sline.strip()
            if sc.startswith("AGY_ERROR") or ("conversation" in sc.lower() and "not found" in sc.lower()):
                parsed["errors"].append(_compact_one_line(sc, 240))
        parsed["raw_tail"] = "\n".join(stdout_text.splitlines()[-40:])
        return parsed

    messages: list[str] = []
    progress_events: list[str] = []
    for line in stdout_text.splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict):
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

        summary = _summarize_codex_event(evt)
        if summary:
            progress_events.append(summary)

    last_msg = last_msg_path.read_text(encoding="utf-8", errors="replace").strip() if last_msg_path.is_file() else ""
    parsed["response"] = last_msg or "\n\n".join(messages).strip()
    parsed["progress_tail"] = progress_events[-8:]
    return parsed


def _cancel_timer_locked(task_id: str) -> None:
    timer = AGENT_TIMERS.pop(task_id, None)
    if timer is not None:
        timer.cancel()


def _count_running_agents() -> int:
    with AGENT_LOCK:
        return sum(1 for proc in AGENT_PROCS.values() if proc.poll() is None)


def _finalize_task_locked(
    task_id: str,
    task_dir: Path,
    returncode: int | None,
    forced_status: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """在持有 AGENT_LOCK 时原子收尾 Agent 任务，返回 (meta, parsed, newly_finalized)。"""
    meta_path = task_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    agent = str(meta["agent"])

    _cancel_timer_locked(task_id)
    AGENT_PROCS.pop(task_id, None)
    start_mono = AGENT_START_MONO.pop(task_id, None)
    recorded_forced = AGENT_FORCED_STATUS.pop(task_id, None)

    parsed = _parse_agent_output(agent, task_dir)
    if parsed["session_id"] and not meta.get("session_id"):
        meta["session_id"] = parsed["session_id"]

    newly_finalized = False
    if meta.get("status") == "running":
        final_status = forced_status or recorded_forced or ("done" if returncode == 0 else "failed")
        meta["status"] = final_status
        meta["returncode"] = returncode
        meta["finished_at"] = meta.get("finished_at") or _now_str()
        if start_mono is not None:
            meta["duration_sec"] = round(max(0.0, time.monotonic() - start_mono), 2)
        else:
            fallback_dur = _parse_created_duration(meta)
            if fallback_dur is not None:
                meta["duration_sec"] = round(fallback_dur, 2)
        security.write_json_atomic(meta_path, meta)
        newly_finalized = True

    lock_name = str(meta.get("resource_lock") or "")
    if lock_name and (newly_finalized or meta.get("status") != "running"):
        security.release_resource_lock(lock_name, task_id)

    ev = AGENT_EVENTS.get(task_id)
    if ev is not None:
        ev.set()

    return meta, parsed, newly_finalized


def _make_agent_gmail_callback(task_dir: Path):
    def _on_done(ok: bool, detail: str) -> None:
        meta_path = task_dir / "meta.json"
        with AGENT_LOCK:
            if not meta_path.is_file():
                return
            try:
                cur = json.loads(meta_path.read_text(encoding="utf-8"))
                cur["gmail_notified"] = ok
                cur["gmail_notify_detail"] = detail
                security.write_json_atomic(meta_path, cur)
            except OSError:
                pass
    return _on_done


def _dispatch_agent_notification(task_dir: Path, meta: dict[str, Any], parsed: dict[str, Any]) -> None:
    git_summary = _get_git_status_summary(str(meta.get("cwd", "")))
    dispatched, reason = notify.notify_agent_finished(
        meta,
        parsed=parsed,
        git_summary=git_summary,
        on_done=_make_agent_gmail_callback(task_dir),
    )
    if not dispatched:
        meta_path = task_dir / "meta.json"
        with AGENT_LOCK:
            if meta_path.is_file():
                try:
                    cur = json.loads(meta_path.read_text(encoding="utf-8"))
                    cur["gmail_notified"] = False
                    cur["gmail_notify_detail"] = reason
                    security.write_json_atomic(meta_path, cur)
                except OSError:
                    pass


def _watch_agent(task_id: str, proc: subprocess.Popen[Any], task_dir: Path) -> None:
    """后台 Watcher：Agent 退出瞬间精准记时、更新 session_id 并触发完成通知。"""
    try:
        rc = proc.wait()
    except Exception:
        rc = proc.poll()

    with AGENT_LOCK:
        meta, parsed, newly_finalized = _finalize_task_locked(task_id, task_dir, rc)
        AGENT_EVENTS.pop(task_id, None)

    if newly_finalized:
        _dispatch_agent_notification(task_dir, meta, parsed)


def _on_agent_timeout(task_id: str) -> None:
    task_dir = AGENT_TASKS_DIR / task_id
    with AGENT_LOCK:
        proc = AGENT_PROCS.get(task_id)
        AGENT_TIMERS.pop(task_id, None)
        if proc is None or proc.poll() is not None:
            return
        AGENT_FORCED_STATUS[task_id] = "timed_out"
        pgid = proc.pid
        ev = AGENT_EVENTS.get(task_id)

    security.kill_process_group(pgid, grace_sec=3.0)
    if ev is not None:
        ev.wait(timeout=4.0)

    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        return
    with AGENT_LOCK:
        meta, parsed, newly_finalized = _finalize_task_locked(
            task_id, task_dir, proc.poll(), forced_status="timed_out"
        )
        AGENT_EVENTS.pop(task_id, None)
    if newly_finalized:
        _dispatch_agent_notification(task_dir, meta, parsed)


def _refresh_task_meta(task_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"任务不存在: {task_dir.name}")

    notify_payload: tuple[dict[str, Any], dict[str, Any]] | None = None
    with AGENT_LOCK:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        task_id = str(meta["task_id"])
        agent = str(meta["agent"])
        proc = AGENT_PROCS.get(task_id)
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                meta, parsed, newly_finalized = _finalize_task_locked(task_id, task_dir, rc)
                AGENT_EVENTS.pop(task_id, None)
                if newly_finalized:
                    notify_payload = (meta, parsed)
                result = (meta, parsed)
            else:
                parsed = _parse_agent_output(agent, task_dir)
                if parsed["session_id"] and not meta.get("session_id"):
                    meta["session_id"] = parsed["session_id"]
                    security.write_json_atomic(meta_path, meta)
                result = (meta, parsed)
        else:
            changed = False
            if meta.get("status") == "running":
                if not security.pid_alive(int(meta.get("pid", 0))):
                    meta["status"] = "finished_after_restart"
                    meta["finished_at"] = meta.get("finished_at") or _now_str()
                    changed = True

            parsed = _parse_agent_output(agent, task_dir)
            if parsed["session_id"] and not meta.get("session_id"):
                meta["session_id"] = parsed["session_id"]
                changed = True
            if meta.get("status") == "finished_after_restart" and parsed["response"]:
                meta["status"] = "done"
                changed = True

            if changed:
                security.write_json_atomic(meta_path, meta)
            result = (meta, parsed)

    if notify_payload is not None:
        _dispatch_agent_notification(task_dir, notify_payload[0], notify_payload[1])
    return result


def _get_git_status_summary(cwd_str: str) -> str:
    """轻量读取工作区 git 变更摘要（超时 2s，非 git 目录静默返回空）。"""
    if not shutil.which("git"):
        return ""
    cwd = Path(cwd_str)
    if not cwd.is_dir():
        return ""
    try:
        res = subprocess.run(
            ["git", "status", "--short"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=2,
        )
        if res.returncode != 0:
            return ""
        lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
        if not lines:
            return ""
        if len(lines) > 20:
            return "\n".join(lines[:20]) + f"\n... (共 {len(lines)} 项变更)"
        return "\n".join(lines)
    except Exception:
        return ""


def get_agent_info() -> str:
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

    lines.append("\n=== 可选执行模式 (mode) 与参数 ===")
    lines.append("- auto（默认）: 允许按指令直接读写文件与执行工具/命令（非交互免确认）")
    lines.append("- edit: 偏编辑模式（agy 使用 accept-edits，codex 使用 workspace-write + approve-for-me）")
    lines.append("- readonly: 只读规划/分析（agy 使用 plan，codex 使用 read-only）")
    lines.append("- effort（agy 支持）: none | low | medium | high | xhigh | max")
    lines.append("- agy 专属可选参数: sandbox=true、disable_slash_commands=true、json_schema（JSON 字符串或白名单 schema 文件路径）")
    lines.append("- 相关只读工具: get_agent_usage（查配额）、list_agy_conversations（查本地历史对话以续聊）")

    quota_summary, quota_warnings = _get_agy_quota_summary(timeout_sec=10.0, use_cache=True)
    if quota_summary:
        lines.append(f"\n=== agy 配额概况 ===\n- {quota_summary}")
        lines.extend(quota_warnings)

    lines.append("\n=== 允许的工作目录 (cwd / add_dirs) ===")
    for root in security.ALLOWED_ROOTS:
        lines.append(f"- {root} ({'可用' if root.exists() else '不存在'})")
    return security.truncate("\n".join(lines))


def _build_stage_notify_instruction(recipient_target: str = "", notify_tag: str = "") -> str:
    """生成附加到 Agent prompt 末尾的阶段汇报指令（显式参数，不依赖子 shell 环境变量继承）。"""
    notify_cli = str((security.BASE_DIR / "notify.py").resolve())
    args = [f"python3 {notify_cli}"]
    if recipient_target:
        args.append(f"--to {recipient_target}")
    if notify_tag:
        args.append(f"--tag {notify_tag}")
    args.extend(
        [
            '--stage "<阶段名>"',
            "--status progress",
            '-s "<简短结果>"',
            '--note "中途阶段进度播报，主任务仍在后台继续运行，仅汇报进度勿重复派发"',
            '-b "<关键指标、输出文件或阻塞原因>"',
        ]
    )
    cmd_line = " ".join(args)
    return (
        "【中途阶段汇报要求（由 WslDesk stage_notify 自动附加）】\n"
        "每完成一个关键阶段，或遇到严重异常阻塞时，立即执行以下命令向我发送阶段进度邮件，然后继续执行后续阶段：\n"
        f"{cmd_line}\n"
        "约束：\n"
        "1. 严禁读取、修改或打印 WLSDesk/config.json（notify.py 会自动复用白名单与代理）。\n"
        "2. 仅在关键阶段节点或遇阻时发送，避免刷屏。\n"
        "3. 全任务最终结束时无需再手动调用 notify.py，WslDesk 会自动发送最终完成总结邮件。"
    )


def start_agent_task(
    agent: str,
    prompt: str,
    cwd: str = "",
    session_id: str = "",
    model: str = "",
    effort: str = "",
    mode: str = "auto",
    add_dirs: list[str] | None = None,
    max_runtime_sec: int | None = None,
    sandbox: bool = False,
    disable_slash_commands: bool = False,
    json_schema: str = "",
    notify_gmail: bool = True,
    notify_to: str = "",
    notify_tag: str = "",
    note: str = "",
    resource_lock: str = "",
    stage_notify: bool = False,
) -> str:
    agent_norm = (agent or "").strip().lower()
    if agent_norm not in ("agy", "codex"):
        raise ValueError("agent 仅支持 'agy' 或 'codex'。")
    if not prompt or not prompt.strip():
        raise ValueError("prompt 不能为空。")
    mode_norm = (mode or "auto").strip().lower()
    if mode_norm not in ("readonly", "edit", "auto"):
        raise ValueError("mode 仅支持 'auto'、'edit' 或 'readonly'。")
    if json_schema and json_schema.strip() and agent_norm != "agy":
        raise ValueError("json_schema 目前仅支持 agy。")

    clean_tag = security.normalize_notify_tag(notify_tag)
    clean_note = security.normalize_note(note)
    clean_lock = security.normalize_resource_lock(resource_lock)

    ncfg = notify.get_gmail_config()
    recipient_email, recipient_alias = "", ""
    if ((notify_gmail or stage_notify) and ncfg.get("enabled", False)) or (notify_to and notify_to.strip()):
        recipient_email, recipient_alias = notify.resolve_gmail_recipient(notify_to)

    schema_mode, schema_payload = _prepare_agy_json_schema(json_schema) if agent_norm == "agy" else ("", "")

    max_conc = int(security.RUNTIME_CONFIG.get("max_concurrent_agents", 3))
    if _count_running_agents() >= max_conc:
        raise RuntimeError(
            f"当前运行中的本地 Agent 任务已达上限 ({max_conc})，请先等待完成或用 stop_agent_task 终止不需要的任务。"
        )

    max_allowed_runtime = int(security.RUNTIME_CONFIG.get("max_agent_runtime_sec", 7200))
    raw_runtime = max_runtime_sec if max_runtime_sec is not None else max_allowed_runtime
    runtime_limit = max(60, min(int(raw_runtime), max_allowed_runtime))

    work_dir = _resolve_agent_dir(cwd)
    extra_dirs = [_resolve_agent_dir(d) for d in (add_dirs or []) if str(d).strip()]
    bin_path = _find_agent_binary(agent_norm)

    task_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    if clean_lock:
        security.acquire_resource_lock(
            clean_lock,
            owner_kind=f"agent:{agent_norm}",
            owner_id=task_id,
            notify_tag=clean_tag,
        )

    task_dir = AGENT_TASKS_DIR / task_id
    task_dir.mkdir(parents=True, exist_ok=True)

    effective_prompt = prompt
    if stage_notify:
        recipient_target = recipient_alias or recipient_email
        effective_prompt = (
            prompt.rstrip() + "\n\n" + _build_stage_notify_instruction(recipient_target, clean_tag)
        )

    last_msg_path = task_dir / "last_message.txt"
    stdout_path = task_dir / "stdout.log"
    stderr_path = task_dir / "stderr.log"
    prompt_path = task_dir / "prompt.txt"
    prompt_path.write_text(effective_prompt, encoding="utf-8")

    json_schema_arg = ""
    if schema_mode == "inline":
        if len(schema_payload.encode("utf-8")) > AGY_INLINE_SCHEMA_LIMIT_BYTES:
            schema_file = task_dir / "schema.json"
            schema_file.write_text(schema_payload, encoding="utf-8")
            json_schema_arg = str(schema_file)
        else:
            json_schema_arg = schema_payload
    elif schema_mode == "file":
        json_schema_arg = schema_payload

    soft_timeout_sec = _compute_agy_soft_timeout_sec(runtime_limit) if agent_norm == "agy" else None
    argv, use_stdin = _build_agent_command(
        agent=agent_norm,
        bin_path=bin_path,
        prompt=effective_prompt,
        prompt_path=prompt_path,
        work_dir=work_dir,
        extra_dirs=extra_dirs,
        session_id=session_id.strip(),
        model=model.strip(),
        effort=effort.strip(),
        mode=mode_norm,
        last_msg_path=last_msg_path,
        soft_timeout_sec=soft_timeout_sec,
        sandbox=sandbox,
        disable_slash_commands=disable_slash_commands,
        json_schema=json_schema_arg,
    )

    child_env = os.environ.copy()
    child_env["WSLDESK_NOTIFY_CLI"] = str((security.BASE_DIR / "notify.py").resolve())
    child_env["WSLDESK_TASK_ID"] = task_id
    child_env.pop("WSLDESK_JOB_ID", None)
    if recipient_alias or recipient_email:
        child_env["WSLDESK_NOTIFY_TO"] = recipient_alias or recipient_email
    else:
        child_env.pop("WSLDESK_NOTIFY_TO", None)
    if clean_tag:
        child_env["WSLDESK_NOTIFY_TAG"] = clean_tag
    else:
        child_env.pop("WSLDESK_NOTIFY_TAG", None)

    stdout_f = stdout_path.open("w", encoding="utf-8")
    stderr_f = stderr_path.open("w", encoding="utf-8")
    stdin_f = prompt_path.open("rb") if use_stdin else None
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(work_dir),
            env=child_env,
            stdin=stdin_f if stdin_f is not None else subprocess.DEVNULL,
            stdout=stdout_f,
            stderr=stderr_f,
            start_new_session=True,
        )
    except Exception:
        if clean_lock:
            security.release_resource_lock(clean_lock, task_id)
        raise
    finally:
        stdout_f.close()
        stderr_f.close()
        if stdin_f is not None:
            stdin_f.close()

    start_mono = time.monotonic()
    meta = {
        "task_id": task_id,
        "agent": agent_norm,
        "status": "running",
        "pid": proc.pid,
        "pgid": proc.pid,
        "cwd": str(work_dir),
        "add_dirs": [str(d) for d in extra_dirs],
        "model": model.strip() or "(default)",
        "effort": effort.strip() or "(default)",
        "mode": mode_norm,
        "requested_session_id": session_id.strip(),
        "session_id": session_id.strip(),
        "prompt_preview": prompt.strip().replace("\n", " ")[:160],
        "created_at": _now_str(),
        "finished_at": "",
        "duration_sec": None,
        "returncode": None,
        "max_runtime_sec": runtime_limit,
        "soft_timeout_sec": soft_timeout_sec,
        "sandbox": bool(sandbox) if agent_norm == "agy" else False,
        "disable_slash_commands": bool(disable_slash_commands) if agent_norm == "agy" else False,
        "json_schema": bool(json_schema_arg),
        "notify_gmail": bool(notify_gmail),
        "stage_notify": bool(stage_notify),
        "notify_tag": clean_tag,
        "recipient": recipient_email,
        "recipient_alias": recipient_alias,
        "note": clean_note,
        "resource_lock": clean_lock,
    }
    security.write_json_atomic(task_dir / "meta.json", meta)

    done_event = threading.Event()
    timer = threading.Timer(runtime_limit, _on_agent_timeout, args=(task_id,))
    timer.daemon = True
    with AGENT_LOCK:
        AGENT_PROCS[task_id] = proc
        AGENT_TIMERS[task_id] = timer
        AGENT_EVENTS[task_id] = done_event
        AGENT_START_MONO[task_id] = start_mono
    timer.start()

    watcher = threading.Thread(
        target=_watch_agent,
        args=(task_id, proc, task_dir),
        name=f"agent-watch-{task_id}",
        daemon=True,
    )
    watcher.start()

    extra_flags = ""
    quota_lines: list[str] = []
    if agent_norm == "agy":
        flags = [f"soft_timeout={soft_timeout_sec}s"]
        if sandbox:
            flags.append("sandbox")
        if disable_slash_commands:
            flags.append("disable_slash_commands")
        if json_schema_arg:
            flags.append("json_schema")
        extra_flags = f" | {', '.join(flags)}"

        if mode_norm == "readonly" and disable_slash_commands:
            quota_lines.append("⚠️ 注意: agy 1.6.x 中 disable_slash_commands=true 时 --mode plan 不生效。")

        quota_summary, quota_warnings = _get_agy_quota_summary(timeout_sec=10.0, use_cache=True)
        if quota_summary:
            quota_lines.append(f"- 当前配额: {quota_summary}")
        quota_lines.extend(quota_warnings)

    prefix = str(ncfg.get("subject_prefix") or "[WslDesk-Done]").strip()
    subject_tag = f"{prefix}[{clean_tag}]" if clean_tag else prefix
    rec_label = f"{recipient_alias} ({recipient_email})" if recipient_alias else (recipient_email or "未配置")
    gmail_note = (
        f"开启（结束后发送至 {rec_label}，主题前缀 {subject_tag}）"
        if (notify_gmail and ncfg.get("enabled", False))
        else "未开启"
    )
    extra_notify_lines: list[str] = []
    if clean_tag:
        extra_notify_lines.append(f"- notify_tag: {clean_tag}")
    if clean_lock:
        extra_notify_lines.append(f"- resource_lock: {clean_lock}")
    if clean_note:
        extra_notify_lines.append(f"- note: {clean_note[:160]}")
    extra_notify_lines.append(f"- Gmail 提醒: {gmail_note}")
    if stage_notify:
        extra_notify_lines.append("- 阶段汇报 (stage_notify): 开启（已自动向 Agent 注入 notify.py 阶段播报指令）")
        if not ncfg.get("enabled", False):
            extra_notify_lines.append("⚠️ 注意: config.json 未开启 gmail_notify，阶段汇报命令将无法实际发信。")
        if mode_norm != "auto":
            extra_notify_lines.append(f"⚠️ 注意: 当前 mode={mode_norm}，Agent 可能无法自主执行 notify.py 发信（建议使用 mode='auto'）。")
        if agent_norm == "agy" and sandbox:
            extra_notify_lines.append("⚠️ 注意: 当前启用了 sandbox=True，agy 终端可能无法联网调用 notify.py 发信。")
    extra_notify_block = "\n" + "\n".join(extra_notify_lines)
    quota_block = ("\n" + "\n".join(quota_lines)) if quota_lines else ""
    return (
        f"已启动后台任务:\n"
        f"- task_id: {task_id}\n"
        f"- agent: {agent_norm} (pid={proc.pid}) | max_runtime_sec: {runtime_limit}s{extra_flags}\n"
        f"- cwd: {work_dir}\n"
        f"- mode: {mode_norm} | model: {meta['model']}\n"
        f"- 续聊 session_id: {meta['session_id'] or '(待生成，完成后通过 get_agent_task 获取)'}"
        f"{extra_notify_block}"
        f"{quota_block}\n"
        f"\n请稍后调用 get_agent_task(task_id='{task_id}', wait_sec=20) 查看执行进度与结果。"
    )


def get_agent_task(task_id: str, tail_lines: int = 80, wait_sec: int = 0) -> str:
    clean_id = security.validate_safe_id(task_id, "task_id")
    task_dir = AGENT_TASKS_DIR / clean_id
    wait = max(0, min(int(wait_sec), 25))

    meta, parsed = _refresh_task_meta(task_dir)
    if meta["status"] == "running" and wait > 0:
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            with AGENT_LOCK:
                ev = AGENT_EVENTS.get(clean_id)
            sleep_slice = min(0.5, max(0.05, deadline - time.monotonic()))
            if ev is not None:
                ev.wait(timeout=sleep_slice)
            else:
                time.sleep(sleep_slice)
            meta, parsed = _refresh_task_meta(task_dir)
            if meta["status"] != "running":
                break

    dur_str = security.format_duration(meta.get("duration_sec"))
    tag = str(meta.get("notify_tag") or "").strip()
    tag_seg = f" | notify_tag: {tag}" if tag else ""
    lock_name = str(meta.get("resource_lock") or "").strip()
    lock_seg = f" | lock: {lock_name}" if lock_name else ""
    lines = [
        f"task_id: {meta['task_id']}{tag_seg}{lock_seg}",
        f"agent: {meta['agent']} | status: {meta['status']} | returncode: {meta.get('returncode')} | duration: {dur_str}",
        f"cwd: {meta['cwd']} | mode: {meta['mode']} | model: {meta['model']}",
        f"created_at: {meta['created_at']} | finished_at: {meta.get('finished_at') or '(进行中)'}",
        f"session_id: {meta.get('session_id') or '(暂未产出)'}",
    ]
    rec = str(meta.get("recipient") or "").strip()
    rec_alias = str(meta.get("recipient_alias") or "").strip()
    if rec:
        lines.append(f"recipient: {f'{rec_alias} ({rec})' if rec_alias else rec}")
    if meta.get("note"):
        lines.append(f"note: {meta['note']}")
    if "gmail_notify_detail" in meta:
        lines.append(f"Gmail 提醒: {'已发送' if meta.get('gmail_notified') else '未发送'} ({meta['gmail_notify_detail']})")
    usage_line = _format_usage_line(parsed.get("usage") or {}, parsed.get("num_turns"))
    if usage_line:
        lines.append(f"usage: {usage_line}")
    if meta["agent"] == "agy" and meta.get("returncode") == 3:
        lines.append("note: agy 返回退出码 3（流式输出中途遇到模型/Agent 错误，已尽量保留部分输出）。")
    if meta["agent"] == "agy" and meta.get("session_id"):
        lines.append(f"local_takeover: agy -r {meta['session_id']} (或在 agy agentview 查看)")
    if parsed["errors"]:
        lines.append("\n[错误信息]")
        lines.extend(f"- {e}" for e in parsed["errors"][:10])
    if parsed["progress_tail"]:
        lines.append("\n[最近执行进度]")
        lines.extend(f"- {ev_line}" for ev_line in parsed["progress_tail"])
    if parsed["response"]:
        lines.append(f"\n[Agent 回复]\n{parsed['response']}")
    elif parsed["raw_tail"]:
        lines.append(f"\n[STDOUT 尾部]\n{parsed['raw_tail']}")

    if meta["status"] != "running":
        git_diff_summary = _get_git_status_summary(str(meta.get("cwd", "")))
        if git_diff_summary:
            lines.append(f"\n[工作区变更 (git status --short)]\n{git_diff_summary}")

    stderr_path = task_dir / "stderr.log"
    if stderr_path.is_file():
        stderr_lines = stderr_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if stderr_lines:
            n = max(1, min(tail_lines, 200))
            lines.append(f"\n[STDERR 最近 {min(n, len(stderr_lines))} 行]\n" + "\n".join(stderr_lines[-n:]))

    return security.truncate("\n".join(lines))


def list_agent_tasks(limit: int = 20, status: str = "all", notify_tag: str = "", notify_to: str = "") -> str:
    if not AGENT_TASKS_DIR.exists():
        return "暂无 Agent 任务记录。"
    limit = max(1, min(limit, 50))
    status_filter = (status or "all").strip().lower()
    tag_filter = (notify_tag or "").strip().lower()
    to_filter = (notify_to or "").strip().lower()
    task_dirs = sorted((p for p in AGENT_TASKS_DIR.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True)
    if not task_dirs:
        return "暂无 Agent 任务记录。"

    rows: list[str] = []
    for tdir in task_dirs:
        try:
            meta, _ = _refresh_task_meta(tdir)
        except Exception as exc:
            if status_filter == "all" and not tag_filter and not to_filter:
                rows.append(f"- {tdir.name}: 读取失败 ({exc})")
            continue
        if status_filter != "all" and str(meta.get("status", "")).lower() != status_filter:
            continue
        cur_tag = str(meta.get("notify_tag") or "").strip()
        if tag_filter and cur_tag.lower() != tag_filter:
            continue
        cur_alias = str(meta.get("recipient_alias") or "").strip()
        cur_rec = str(meta.get("recipient") or "").strip()
        if to_filter and to_filter not in (cur_alias.lower(), cur_rec.lower()):
            continue
        dur_str = security.format_duration(meta.get("duration_sec"))
        tag_disp = cur_tag or "-"
        to_disp = cur_alias or cur_rec or "-"
        lock_disp = f" | lock={meta['resource_lock']}" if meta.get("resource_lock") else ""
        preview = str(meta.get("note") or meta.get("prompt_preview") or "").replace("\n", " ")[:90]
        rows.append(
            f"- {meta['task_id']} | {meta['agent']} | {meta['status']} | {dur_str} | "
            f"session={meta.get('session_id') or '-'} | tag={tag_disp} | to={to_disp}{lock_disp} | {preview}"
        )
        if len(rows) >= limit:
            break

    if not rows:
        return f"未找到符合条件的 Agent 任务（status={status_filter}, notify_tag={notify_tag or '*'}, notify_to={notify_to or '*'}）。"
    return security.truncate(f"共 {len(task_dirs)} 条记录（展示 {len(rows)} 条）：\n" + "\n".join(rows))


def stop_agent_task(task_id: str) -> str:
    """按进程组终止正在运行的 Agent 后台任务（支持服务重启后按 meta.json 中 pgid/pid 回退清理）。"""
    clean_id = security.validate_safe_id(task_id, "task_id")
    task_dir = AGENT_TASKS_DIR / clean_id
    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"任务不存在: {clean_id}")

    pgid_to_kill = 0
    done_event: threading.Event | None = None
    in_memory_proc: subprocess.Popen[Any] | None = None

    with AGENT_LOCK:
        proc = AGENT_PROCS.get(clean_id)
        if proc is not None and proc.poll() is None:
            _cancel_timer_locked(clean_id)
            AGENT_FORCED_STATUS[clean_id] = "stopped"
            pgid_to_kill = proc.pid
            done_event = AGENT_EVENTS.get(clean_id)
            in_memory_proc = proc

    if in_memory_proc is not None:
        security.kill_process_group(pgid_to_kill, grace_sec=3.0)
        if done_event is not None:
            done_event.wait(timeout=4.0)
        with AGENT_LOCK:
            meta, parsed, newly_finalized = _finalize_task_locked(
                clean_id, task_dir, in_memory_proc.poll(), forced_status="stopped"
            )
            AGENT_EVENTS.pop(clean_id, None)
        if newly_finalized:
            _dispatch_agent_notification(task_dir, meta, parsed)
        return f"已终止任务 {clean_id} 及其进程组。"

    # 非内存托管（已结束，或服务重启后的遗留运行中进程）：锁外调用 _refresh_task_meta，避免死锁
    meta, _ = _refresh_task_meta(task_dir)
    if meta["status"] != "running":
        return f"任务 {clean_id} 当前未在运行（状态: {meta['status']}）。"

    pgid = int(meta.get("pgid") or meta.get("pid") or 0)
    security.kill_process_group(pgid, grace_sec=3.0)
    with AGENT_LOCK:
        meta, parsed, newly_finalized = _finalize_task_locked(
            clean_id, task_dir, None, forced_status="stopped"
        )
    if newly_finalized:
        _dispatch_agent_notification(task_dir, meta, parsed)
    return f"已终止任务 {clean_id} 及其进程组（按记录 PID={pgid} 清理）。"


def get_agent_task_summary(task_id: str) -> str:
    """供 handoff 模块查询单个 Agent 任务的实时一行摘要。"""
    clean_id = security.validate_safe_id(task_id, "task_id")
    task_dir = AGENT_TASKS_DIR / clean_id
    try:
        meta, _ = _refresh_task_meta(task_dir)
    except Exception as exc:
        return f"{clean_id}: 无法读取 ({exc})"
    dur_str = security.format_duration(meta.get("duration_sec"))
    return f"{clean_id} | {meta['agent']} | {meta['status']} | {dur_str} | session={meta.get('session_id') or '-'}"
