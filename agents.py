"""本地 CLI Agent (agy / codex) 后台任务管理，支持有界等待与进程组终止。"""

from __future__ import annotations

import datetime
import json
import os
import secrets
import signal
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import security

AGENT_TASKS_DIR = security.BASE_DIR / ".agent_tasks"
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


def _find_agent_binary(agent: str) -> str:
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
            if not security.pid_alive(int(meta.get("pid", 0))):
                meta["status"] = "finished_after_restart"
                meta["finished_at"] = meta.get("finished_at") or datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    parsed = _parse_agent_output(agent, task_dir)
    if parsed["session_id"] and not meta.get("session_id"):
        meta["session_id"] = parsed["session_id"]
    if meta.get("status") == "finished_after_restart" and parsed["response"]:
        meta["status"] = "done"

    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta, parsed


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

    lines.append("\n=== 可选执行模式 (mode) ===")
    lines.append("- auto（默认）: 允许按指令直接读写文件与执行工具/命令（非交互免确认）")
    lines.append("- edit: 偏编辑模式（agy 使用 accept-edits，codex 使用 workspace-write + approve-for-me）")
    lines.append("- readonly: 只读规划/分析（agy 使用 plan，codex 使用 read-only）")

    lines.append("\n=== 允许的工作目录 (cwd / add_dirs) ===")
    for root in security.ALLOWED_ROOTS:
        lines.append(f"- {root} ({'可用' if root.exists() else '不存在'})")
    return security.truncate("\n".join(lines))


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
            time.sleep(0.5)
            meta, parsed = _refresh_task_meta(task_dir)
            if meta["status"] != "running":
                break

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

    return security.truncate("\n".join(lines))


def list_agent_tasks(limit: int = 20) -> str:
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
    return security.truncate("\n".join(lines))


def stop_agent_task(task_id: str) -> str:
    clean_id = security.validate_safe_id(task_id, "task_id")
    task_dir = AGENT_TASKS_DIR / clean_id
    meta_path = task_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"任务不存在: {clean_id}")

    with AGENT_LOCK:
        proc = AGENT_PROCS.get(clean_id)
        if proc is None or proc.poll() is not None:
            meta, _ = _refresh_task_meta(task_dir)
            return f"任务 {clean_id} 当前未在运行（状态: {meta['status']}）。"
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait(timeout=3)
        AGENT_PROCS.pop(clean_id, None)

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["status"] = "stopped"
    meta["returncode"] = proc.returncode
    meta["finished_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return f"已终止任务 {clean_id}。"


def get_agent_task_summary(task_id: str) -> str:
    """供 handoff 模块查询单个 Agent 任务的实时一行摘要。"""
    clean_id = security.validate_safe_id(task_id, "task_id")
    task_dir = AGENT_TASKS_DIR / clean_id
    try:
        meta, _ = _refresh_task_meta(task_dir)
    except Exception as exc:
        return f"{clean_id}: 无法读取 ({exc})"
    return f"{clean_id} | {meta['agent']} | {meta['status']} | session={meta.get('session_id') or '-'}"
