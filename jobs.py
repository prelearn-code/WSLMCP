"""普通命令的同步执行 + 超时自动转后台异步 Job 管理器。"""

from __future__ import annotations

import datetime
import json
import os
import secrets
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import security

JOBS_DIR = security.BASE_DIR / ".jobs"
JOB_PROCS: dict[str, subprocess.Popen[Any]] = {}
JOB_TIMERS: dict[str, threading.Timer] = {}
JOB_LOCK = threading.Lock()


def _now_str() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _kill_process_group(pgid: int, grace_sec: float = 2.0) -> None:
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        return

    deadline = time.monotonic() + grace_sec
    while time.monotonic() < deadline:
        if not security.pid_alive(pgid):
            return
        time.sleep(0.1)

    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass


def _cancel_timer_locked(job_id: str) -> None:
    timer = JOB_TIMERS.pop(job_id, None)
    if timer is not None:
        timer.cancel()


def _on_job_timeout(job_id: str) -> None:
    job_dir = JOBS_DIR / job_id
    meta_path = job_dir / "meta.json"
    with JOB_LOCK:
        proc = JOB_PROCS.get(job_id)
        JOB_TIMERS.pop(job_id, None)
        if proc is None or proc.poll() is not None:
            return
        pgid = proc.pid
        _kill_process_group(pgid)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        rc = proc.returncode
        JOB_PROCS.pop(job_id, None)

    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("status") == "running":
                meta["status"] = "timed_out"
                meta["returncode"] = rc
                meta["finished_at"] = _now_str()
                meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError:
            pass


def _decode_utf8_safe(raw: bytes) -> tuple[str, int]:
    """按 UTF-8 字符边界安全解码，返回 (text, consumed_bytes)。"""
    if not raw:
        return "", 0
    # 若末尾截断了多字节 UTF-8 序列，最多回退 3 字节
    end = len(raw)
    for trim in range(min(4, len(raw))):
        try:
            return raw[: end - trim].decode("utf-8"), end - trim
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), len(raw)


def _read_log_chunk(log_path: Path, offset: int, max_bytes: int) -> tuple[str, int, int]:
    """从字节偏移读取日志，返回 (text, next_offset, total_size)。"""
    if not log_path.is_file():
        return "", 0, 0
    total_size = log_path.stat().st_size
    safe_offset = max(0, min(offset, total_size))
    if safe_offset >= total_size:
        return "", safe_offset, total_size

    with log_path.open("rb") as f:
        f.seek(safe_offset)
        raw = f.read(max_bytes)

    if safe_offset + len(raw) < total_size:
        text, consumed = _decode_utf8_safe(raw)
        if consumed == 0:
            text = raw.decode("utf-8", errors="replace")
            consumed = len(raw)
    else:
        text = raw.decode("utf-8", errors="replace")
        consumed = len(raw)

    return text, safe_offset + consumed, total_size


def _refresh_job_meta(job_dir: Path) -> dict[str, Any]:
    meta_path = job_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"Job 不存在: {job_dir.name}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    job_id = str(meta["job_id"])

    changed = False
    with JOB_LOCK:
        proc = JOB_PROCS.get(job_id)
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                _cancel_timer_locked(job_id)
                JOB_PROCS.pop(job_id, None)
                meta["returncode"] = rc
                meta["finished_at"] = meta.get("finished_at") or _now_str()
                if meta.get("status") == "running":
                    meta["status"] = "done" if rc == 0 else "failed"
                changed = True
        elif meta.get("status") == "running":
            if not security.pid_alive(int(meta.get("pid", 0))):
                meta["status"] = "finished_after_restart"
                meta["finished_at"] = meta.get("finished_at") or _now_str()
                changed = True

    if changed:
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def _count_running_jobs() -> int:
    with JOB_LOCK:
        alive_ids = []
        for jid, proc in list(JOB_PROCS.items()):
            if proc.poll() is None:
                alive_ids.append(jid)
        return len(alive_ids)


def run_command(
    command: str,
    cwd: str = "",
    sync_wait_sec: int | None = None,
    max_runtime_sec: int = 600,
    timeout_sec: int | None = None,
) -> str:
    """在白名单工作目录中执行受控命令。短命令同步返回；超出 sync_wait_sec 自动转后台 Job 并返回 job_id。"""
    mode, validated = security.validate_command(command)
    work_dir = security.resolve_work_dir(cwd)

    max_conc = int(security.RUNTIME_CONFIG.get("max_concurrent_jobs", 5))
    if _count_running_jobs() >= max_conc:
        raise RuntimeError(f"当前运行中的后台 Job 已达上限 ({max_conc})，请先等待完成或用 stop_job 终止不需要的任务。")

    default_sync = int(security.RUNTIME_CONFIG.get("default_sync_wait_sec", 15))
    raw_sync = sync_wait_sec if sync_wait_sec is not None else (timeout_sec if timeout_sec is not None else default_sync)
    sync_wait = max(1, min(int(raw_sync), 25))

    max_allowed_runtime = int(security.RUNTIME_CONFIG.get("max_job_runtime_sec", 1800))
    runtime_limit = max(sync_wait, min(int(max_runtime_sec), max_allowed_runtime))

    job_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    job_dir = JOBS_DIR / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = job_dir / "stdout.log"
    stderr_path = job_dir / "stderr.log"

    stdout_f = stdout_path.open("wb")
    stderr_f = stderr_path.open("wb")
    try:
        if mode == "allowlist":
            proc = subprocess.Popen(
                validated,
                cwd=str(work_dir),
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=stdout_f,
                stderr=stderr_f,
                start_new_session=True,
            )
        else:
            proc = subprocess.Popen(
                validated,
                cwd=str(work_dir),
                shell=True,
                executable="/bin/bash",
                stdin=subprocess.DEVNULL,
                stdout=stdout_f,
                stderr=stderr_f,
                start_new_session=True,
            )
    finally:
        stdout_f.close()
        stderr_f.close()

    meta: dict[str, Any] = {
        "job_id": job_id,
        "command": command.strip(),
        "cwd": str(work_dir),
        "mode": mode,
        "status": "running",
        "pid": proc.pid,
        "pgid": proc.pid,
        "created_at": _now_str(),
        "finished_at": "",
        "returncode": None,
        "max_runtime_sec": runtime_limit,
    }
    (job_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    timer = threading.Timer(runtime_limit, _on_job_timeout, args=(job_id,))
    timer.daemon = True
    with JOB_LOCK:
        JOB_PROCS[job_id] = proc
        JOB_TIMERS[job_id] = timer
    timer.start()

    try:
        proc.wait(timeout=sync_wait)
    except subprocess.TimeoutExpired:
        pass

    meta = _refresh_job_meta(job_dir)
    out_text, out_next, out_total = _read_log_chunk(stdout_path, 0, 16000)
    err_text, err_next, err_total = _read_log_chunk(stderr_path, 0, 8000)

    if meta["status"] != "running":
        parts = [
            f"工作目录: {work_dir}",
            f"命令: {meta['command']}",
            f"状态: {meta['status']} | 退出码: {meta.get('returncode')} | job_id: {job_id}",
        ]
        if out_text:
            parts.append(f"\n[STDOUT]\n{out_text.rstrip()}")
            if out_next < out_total:
                parts.append(
                    f"... [STDOUT 尚有剩余，可用 observe_job(job_id='{job_id}', wait_sec=0, stdout_offset={out_next}) 续读]"
                )
        if err_text:
            parts.append(f"\n[STDERR]\n{err_text.rstrip()}")
            if err_next < err_total:
                parts.append(
                    f"... [STDERR 尚有剩余，可用 observe_job(job_id='{job_id}', wait_sec=0, stderr_offset={err_next}) 续读]"
                )
        if not out_text and not err_text:
            parts.append("\n(无输出)")
        return security.truncate("\n".join(parts))

    parts = [
        f"命令已转入后台运行（超过同步等待 {sync_wait}s，未中断）:",
        f"- job_id: {job_id}",
        f"- status: running | pid: {meta['pid']} | max_runtime_sec: {runtime_limit}s",
        f"- cwd: {work_dir}",
        f"- command: {meta['command']}",
        f"- next_stdout_offset: {out_next} (total={out_total}) | next_stderr_offset: {err_next} (total={err_total})",
    ]
    if out_text:
        parts.append(f"\n[已捕获 STDOUT]\n{out_text.rstrip()}")
    if err_text:
        parts.append(f"\n[已捕获 STDERR]\n{err_text.rstrip()}")
    parts.append(
        f"\n后续请调用 observe_job(job_id='{job_id}', wait_sec=20, stdout_offset={out_next}, stderr_offset={err_next}) 增量观察，或调用 stop_job(job_id='{job_id}') 终止。"
    )
    return security.truncate("\n".join(parts))


def observe_job(
    job_id: str,
    wait_sec: int = 20,
    stdout_offset: int = 0,
    stderr_offset: int = 0,
    max_bytes: int = 16000,
) -> str:
    """有界等待并按字节偏移增量读取后台 Job 的输出与状态。"""
    clean_id = security.validate_safe_id(job_id, "job_id")
    job_dir = JOBS_DIR / clean_id
    stdout_path = job_dir / "stdout.log"
    stderr_path = job_dir / "stderr.log"

    wait = max(0, min(int(wait_sec), 25))
    chunk_limit = max(1024, min(int(max_bytes), 64000))
    so = max(0, int(stdout_offset))
    se = max(0, int(stderr_offset))

    meta = _refresh_job_meta(job_dir)
    if meta["status"] == "running" and wait > 0:
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            meta = _refresh_job_meta(job_dir)
            if meta["status"] != "running":
                break
            cur_out = stdout_path.stat().st_size if stdout_path.is_file() else 0
            cur_err = stderr_path.stat().st_size if stderr_path.is_file() else 0
            if (cur_out - so) >= chunk_limit or (cur_err - se) >= chunk_limit:
                break
            time.sleep(0.5)

    meta = _refresh_job_meta(job_dir)
    out_text, out_next, out_total = _read_log_chunk(stdout_path, so, chunk_limit)
    err_text, err_next, err_total = _read_log_chunk(stderr_path, se, chunk_limit)

    lines = [
        f"job_id: {meta['job_id']}",
        f"status: {meta['status']} | returncode: {meta.get('returncode')} | pid: {meta.get('pid')}",
        f"cwd: {meta['cwd']} | command: {meta['command']}",
        f"created_at: {meta['created_at']} | finished_at: {meta.get('finished_at') or '(进行中)'}",
        f"stdout_offset: {so} -> {out_next} (total={out_total}, eof={out_next >= out_total})",
        f"stderr_offset: {se} -> {err_next} (total={err_total}, eof={err_next >= err_total})",
    ]
    if out_text:
        lines.append(f"\n[STDOUT 增量]\n{out_text.rstrip()}")
    if err_text:
        lines.append(f"\n[STDERR 增量]\n{err_text.rstrip()}")
    if not out_text and not err_text:
        lines.append("\n(本次无新增输出)")
    if meta["status"] == "running" or out_next < out_total or err_next < err_total:
        lines.append(
            f"\n下一步: observe_job(job_id='{clean_id}', wait_sec=20, stdout_offset={out_next}, stderr_offset={err_next})"
        )
    return security.truncate("\n".join(lines))


def list_jobs(limit: int = 20, status: str = "all") -> str:
    """列出最近的普通命令 Job（按时间倒序）。"""
    if not JOBS_DIR.exists():
        return "暂无普通命令 Job 记录。"
    limit = max(1, min(int(limit), 50))
    status_filter = (status or "all").strip().lower()
    job_dirs = sorted((p for p in JOBS_DIR.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True)
    if not job_dirs:
        return "暂无普通命令 Job 记录。"

    rows: list[str] = []
    for jdir in job_dirs:
        try:
            meta = _refresh_job_meta(jdir)
        except Exception as exc:
            if status_filter == "all":
                rows.append(f"- {jdir.name}: 读取失败 ({exc})")
            continue
        if status_filter != "all" and str(meta.get("status", "")).lower() != status_filter:
            continue
        cmd_preview = str(meta.get("command", ""))[:90]
        rows.append(
            f"- {meta['job_id']} | {meta['status']} | rc={meta.get('returncode')} | "
            f"cwd={meta['cwd']} | {cmd_preview}"
        )
        if len(rows) >= limit:
            break

    if not rows:
        return f"未找到状态为 '{status_filter}' 的 Job 记录。"
    return security.truncate(f"共展示 {len(rows)} 条 Job 记录（筛选: {status_filter}）：\n" + "\n".join(rows))


def stop_job(job_id: str) -> str:
    """按进程组终止正在运行的后台 Job。"""
    clean_id = security.validate_safe_id(job_id, "job_id")
    job_dir = JOBS_DIR / clean_id
    meta_path = job_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"Job 不存在: {clean_id}")

    with JOB_LOCK:
        proc = JOB_PROCS.get(clean_id)
        _cancel_timer_locked(clean_id)
        if proc is not None and proc.poll() is None:
            _kill_process_group(proc.pid)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
            rc = proc.returncode
            JOB_PROCS.pop(clean_id, None)
        else:
            meta = _refresh_job_meta(job_dir)
            if meta["status"] != "running":
                return f"Job {clean_id} 当前未在运行（状态: {meta['status']}）。"
            pgid = int(meta.get("pgid") or meta.get("pid") or 0)
            _kill_process_group(pgid)
            rc = None

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["status"] = "stopped"
    meta["returncode"] = rc
    meta["finished_at"] = _now_str()
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return f"已终止 Job {clean_id} 及其进程组。"


def get_job_summary(job_id: str) -> str:
    """供 handoff 模块查询单个 Job 的一行实时摘要。"""
    clean_id = security.validate_safe_id(job_id, "job_id")
    job_dir = JOBS_DIR / clean_id
    try:
        meta = _refresh_job_meta(job_dir)
    except Exception as exc:
        return f"{clean_id}: 无法读取 ({exc})"
    cmd_preview = str(meta.get("command", ""))[:70]
    return f"{clean_id} | {meta['status']} | rc={meta.get('returncode')} | {cmd_preview}"
