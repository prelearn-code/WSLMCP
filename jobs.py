"""普通命令的同步执行 + 超时自动转后台异步 Job 管理器（含后台 Watcher 与完成通知）。"""

from __future__ import annotations

import datetime
import json
import os
import secrets
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import notify
import security

JOBS_DIR = security.BASE_DIR / ".jobs"
JOB_PROCS: dict[str, subprocess.Popen[Any]] = {}
JOB_TIMERS: dict[str, threading.Timer] = {}
JOB_EVENTS: dict[str, threading.Event] = {}
JOB_START_MONO: dict[str, float] = {}
JOB_FORCED_STATUS: dict[str, str] = {}
JOB_PROMOTED: set[str] = set()
JOB_LOCK = threading.Lock()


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


def _cancel_timer_locked(job_id: str) -> None:
    timer = JOB_TIMERS.pop(job_id, None)
    if timer is not None:
        timer.cancel()


def _finalize_job_locked(
    job_id: str,
    job_dir: Path,
    returncode: int | None,
    forced_status: str | None = None,
) -> tuple[dict[str, Any], bool, bool]:
    """在持有 JOB_LOCK 时原子收尾 Job，返回 (meta, newly_finalized, was_promoted)。"""
    meta_path = job_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    _cancel_timer_locked(job_id)
    JOB_PROCS.pop(job_id, None)
    start_mono = JOB_START_MONO.pop(job_id, None)
    recorded_forced = JOB_FORCED_STATUS.pop(job_id, None)
    was_promoted = job_id in JOB_PROMOTED
    JOB_PROMOTED.discard(job_id)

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
        if was_promoted:
            meta["promoted_to_background"] = True
        security.write_json_atomic(meta_path, meta)
        newly_finalized = True

    lock_name = str(meta.get("resource_lock") or "")
    if lock_name and (newly_finalized or meta.get("status") != "running"):
        security.release_resource_lock(lock_name, job_id)

    ev = JOB_EVENTS.get(job_id)
    if ev is not None:
        ev.set()

    return meta, newly_finalized, was_promoted


def _read_job_tail_for_email(job_dir: Path, max_chars: int = 4000) -> str:
    sections: list[str] = []
    for label, fname in (("STDOUT", "stdout.log"), ("STDERR", "stderr.log")):
        fpath = job_dir / fname
        if not fpath.is_file():
            continue
        try:
            text, _, total = _read_log_chunk(fpath, max(0, fpath.stat().st_size - max_chars), max_chars)
        except OSError:
            continue
        if text.strip():
            prefix = f"... [仅展示末尾 {len(text)} / {total} 字节]\n" if total > max_chars else ""
            sections.append(f"[{label}]\n{prefix}{text.strip()}")
    return "\n\n".join(sections)[:max_chars]


def _make_job_gmail_callback(job_id: str, job_dir: Path):
    def _on_done(ok: bool, detail: str) -> None:
        meta_path = job_dir / "meta.json"
        with JOB_LOCK:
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


def _dispatch_job_notification(job_id: str, job_dir: Path, meta: dict[str, Any], *, promoted_to_background: bool) -> None:
    tail_log = _read_job_tail_for_email(job_dir)
    dispatched, reason = notify.notify_job_finished(
        meta,
        promoted_to_background=promoted_to_background,
        tail_log=tail_log,
        on_done=_make_job_gmail_callback(job_id, job_dir),
    )
    if not dispatched:
        meta_path = job_dir / "meta.json"
        with JOB_LOCK:
            if meta_path.is_file():
                try:
                    cur = json.loads(meta_path.read_text(encoding="utf-8"))
                    cur["gmail_notified"] = False
                    cur["gmail_notify_detail"] = reason
                    security.write_json_atomic(meta_path, cur)
                except OSError:
                    pass


def _watch_job(job_id: str, proc: subprocess.Popen[Any], job_dir: Path) -> None:
    """后台 Watcher：进程退出瞬间精准记时、释放句柄并按阈值发通知。"""
    try:
        rc = proc.wait()
    except Exception:
        rc = proc.poll()

    with JOB_LOCK:
        meta, newly_finalized, was_promoted = _finalize_job_locked(job_id, job_dir, rc)
        JOB_EVENTS.pop(job_id, None)

    if newly_finalized:
        _dispatch_job_notification(job_id, job_dir, meta, promoted_to_background=was_promoted)


def _on_job_timeout(job_id: str) -> None:
    job_dir = JOBS_DIR / job_id
    with JOB_LOCK:
        proc = JOB_PROCS.get(job_id)
        JOB_TIMERS.pop(job_id, None)
        if proc is None or proc.poll() is not None:
            return
        JOB_FORCED_STATUS[job_id] = "timed_out"
        pgid = proc.pid
        ev = JOB_EVENTS.get(job_id)

    security.kill_process_group(pgid)
    if ev is not None:
        ev.wait(timeout=3.0)

    # 兜底：若 watcher 尚未收尾，直接收尾
    meta_path = job_dir / "meta.json"
    if not meta_path.is_file():
        return
    with JOB_LOCK:
        meta, newly_finalized, was_promoted = _finalize_job_locked(
            job_id, job_dir, proc.poll(), forced_status="timed_out"
        )
        JOB_EVENTS.pop(job_id, None)
    if newly_finalized:
        _dispatch_job_notification(job_id, job_dir, meta, promoted_to_background=was_promoted)


def _decode_utf8_safe(raw: bytes) -> tuple[str, int]:
    """按 UTF-8 字符边界安全解码，返回 (text, consumed_bytes)。"""
    if not raw:
        return "", 0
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

    notify_payload: tuple[dict[str, Any], bool] | None = None
    with JOB_LOCK:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        job_id = str(meta["job_id"])
        proc = JOB_PROCS.get(job_id)
        if proc is not None:
            rc = proc.poll()
            if rc is not None:
                meta, newly_finalized, was_promoted = _finalize_job_locked(job_id, job_dir, rc)
                JOB_EVENTS.pop(job_id, None)
                if newly_finalized:
                    notify_payload = (meta, was_promoted)
        elif meta.get("status") == "running":
            if not security.pid_alive(int(meta.get("pid", 0))):
                meta["status"] = "finished_after_restart"
                meta["finished_at"] = meta.get("finished_at") or _now_str()
                security.write_json_atomic(meta_path, meta)

    if notify_payload is not None:
        _dispatch_job_notification(str(notify_payload[0]["job_id"]), job_dir, notify_payload[0], promoted_to_background=notify_payload[1])
    return meta


def _count_running_jobs() -> int:
    with JOB_LOCK:
        return sum(1 for proc in JOB_PROCS.values() if proc.poll() is None)


def run_command(
    command: str,
    cwd: str = "",
    sync_wait_sec: int | None = None,
    max_runtime_sec: int = 600,
    timeout_sec: int | None = None,
    notify_gmail: bool = True,
    notify_to: str = "",
    notify_tag: str = "",
    note: str = "",
    resource_lock: str = "",
) -> str:
    """在白名单工作目录中执行受控命令。短命令同步返回；超出 sync_wait_sec 自动转后台 Job 并返回 job_id。"""
    work_dir = security.resolve_work_dir(cwd)
    mode, validated = security.validate_command(command, work_dir=work_dir)

    clean_tag = security.normalize_notify_tag(notify_tag)
    clean_note = security.normalize_note(note)
    clean_lock = security.normalize_resource_lock(resource_lock)

    ncfg = notify.get_gmail_config()
    recipient_email, recipient_alias = "", ""
    if (notify_gmail and ncfg.get("enabled", False)) or (notify_to and notify_to.strip()):
        recipient_email, recipient_alias = notify.resolve_gmail_recipient(notify_to)

    max_conc = int(security.RUNTIME_CONFIG.get("max_concurrent_jobs", 5))
    if _count_running_jobs() >= max_conc:
        raise RuntimeError(f"当前运行中的后台 Job 已达上限 ({max_conc})，请先等待完成或用 stop_job 终止不需要的任务。")

    default_sync = int(security.RUNTIME_CONFIG.get("default_sync_wait_sec", 15))
    raw_sync = sync_wait_sec if sync_wait_sec is not None else (timeout_sec if timeout_sec is not None else default_sync)
    sync_wait = max(1, min(int(raw_sync), 25))

    max_allowed_runtime = int(security.RUNTIME_CONFIG.get("max_job_runtime_sec", 1800))
    runtime_limit = max(sync_wait, min(int(max_runtime_sec), max_allowed_runtime))

    job_id = f"{datetime.datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    if clean_lock:
        security.acquire_resource_lock(
            clean_lock,
            owner_kind="job",
            owner_id=job_id,
            notify_tag=clean_tag,
        )

    job_dir = JOBS_DIR / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = job_dir / "stdout.log"
    stderr_path = job_dir / "stderr.log"

    child_env = os.environ.copy()
    child_env["WSLDESK_NOTIFY_CLI"] = str((security.BASE_DIR / "notify.py").resolve())
    child_env["WSLDESK_JOB_ID"] = job_id
    child_env.pop("WSLDESK_TASK_ID", None)
    if recipient_alias or recipient_email:
        child_env["WSLDESK_NOTIFY_TO"] = recipient_alias or recipient_email
    else:
        child_env.pop("WSLDESK_NOTIFY_TO", None)
    if clean_tag:
        child_env["WSLDESK_NOTIFY_TAG"] = clean_tag
    else:
        child_env.pop("WSLDESK_NOTIFY_TAG", None)

    stdout_f = stdout_path.open("wb")
    stderr_f = stderr_path.open("wb")
    try:
        if mode == "allowlist":
            proc = subprocess.Popen(
                validated,
                cwd=str(work_dir),
                env=child_env,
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
                env=child_env,
                shell=True,
                executable="/bin/bash",
                stdin=subprocess.DEVNULL,
                stdout=stdout_f,
                stderr=stderr_f,
                start_new_session=True,
            )
    except Exception:
        if clean_lock:
            security.release_resource_lock(clean_lock, job_id)
        raise
    finally:
        stdout_f.close()
        stderr_f.close()

    start_mono = time.monotonic()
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
        "duration_sec": None,
        "returncode": None,
        "max_runtime_sec": runtime_limit,
        "promoted_to_background": False,
        "notify_gmail": bool(notify_gmail),
        "notify_tag": clean_tag,
        "recipient": recipient_email,
        "recipient_alias": recipient_alias,
        "note": clean_note,
        "resource_lock": clean_lock,
    }
    security.write_json_atomic(job_dir / "meta.json", meta)

    done_event = threading.Event()
    timer = threading.Timer(runtime_limit, _on_job_timeout, args=(job_id,))
    timer.daemon = True
    with JOB_LOCK:
        JOB_PROCS[job_id] = proc
        JOB_TIMERS[job_id] = timer
        JOB_EVENTS[job_id] = done_event
        JOB_START_MONO[job_id] = start_mono
    timer.start()

    watcher = threading.Thread(
        target=_watch_job,
        args=(job_id, proc, job_dir),
        name=f"job-watch-{job_id}",
        daemon=True,
    )
    watcher.start()

    finished_in_sync = done_event.wait(timeout=sync_wait)
    if not finished_in_sync:
        with JOB_LOCK:
            if job_id in JOB_PROCS:
                JOB_PROMOTED.add(job_id)

    meta = _refresh_job_meta(job_dir)
    out_text, out_next, out_total = _read_log_chunk(stdout_path, 0, 16000)
    err_text, err_next, err_total = _read_log_chunk(stderr_path, 0, 8000)

    if meta["status"] != "running":
        dur_str = security.format_duration(meta.get("duration_sec"))
        parts = [
            f"工作目录: {work_dir}",
            f"命令: {meta['command']}",
            f"状态: {meta['status']} | 退出码: {meta.get('returncode')} | 耗时: {dur_str} | job_id: {job_id}",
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

    prefix = str(ncfg.get("subject_prefix") or "[WslDesk-Done]").strip()
    subject_tag = f"{prefix}[{clean_tag}]" if clean_tag else prefix
    rec_label = f"{recipient_alias} ({recipient_email})" if recipient_alias else (recipient_email or "未配置")
    gmail_note = (
        f"开启（结束后发送至 {rec_label}，主题前缀 {subject_tag}）"
        if (notify_gmail and ncfg.get("enabled", False))
        else "未开启"
    )
    parts = [
        f"命令已转入后台运行（超过同步等待 {sync_wait}s，未中断）:",
        f"- job_id: {job_id}",
        f"- status: running | pid: {meta['pid']} | max_runtime_sec: {runtime_limit}s",
    ]
    if clean_tag:
        parts.append(f"- notify_tag: {clean_tag}")
    if clean_lock:
        parts.append(f"- resource_lock: {clean_lock}")
    if clean_note:
        parts.append(f"- note: {clean_note[:160]}")
    parts.extend(
        [
            f"- Gmail 提醒: {gmail_note}",
            f"- cwd: {work_dir}",
            f"- command: {meta['command']}",
            f"- next_stdout_offset: {out_next} (total={out_total}) | next_stderr_offset: {err_next} (total={err_total})",
        ]
    )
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
            with JOB_LOCK:
                ev = JOB_EVENTS.get(clean_id)
            sleep_slice = min(0.5, max(0.05, deadline - time.monotonic()))
            if ev is not None:
                if ev.wait(timeout=sleep_slice):
                    break
            else:
                time.sleep(sleep_slice)

    meta = _refresh_job_meta(job_dir)
    out_text, out_next, out_total = _read_log_chunk(stdout_path, so, chunk_limit)
    err_text, err_next, err_total = _read_log_chunk(stderr_path, se, chunk_limit)

    dur_str = security.format_duration(meta.get("duration_sec"))
    tag = str(meta.get("notify_tag") or "").strip()
    tag_seg = f" | notify_tag: {tag}" if tag else ""
    lock_name = str(meta.get("resource_lock") or "").strip()
    lock_seg = f" | lock: {lock_name}" if lock_name else ""
    lines = [
        f"job_id: {meta['job_id']}{tag_seg}{lock_seg}",
        f"status: {meta['status']} | returncode: {meta.get('returncode')} | pid: {meta.get('pid')} | duration: {dur_str}",
        f"cwd: {meta['cwd']} | command: {meta['command']}",
        f"created_at: {meta['created_at']} | finished_at: {meta.get('finished_at') or '(进行中)'}",
        f"stdout_offset: {so} -> {out_next} (total={out_total}, eof={out_next >= out_total})",
        f"stderr_offset: {se} -> {err_next} (total={err_total}, eof={err_next >= err_total})",
    ]
    rec = str(meta.get("recipient") or "").strip()
    rec_alias = str(meta.get("recipient_alias") or "").strip()
    if rec:
        lines.append(f"recipient: {f'{rec_alias} ({rec})' if rec_alias else rec}")
    if meta.get("note"):
        lines.append(f"note: {meta['note']}")
    if "gmail_notify_detail" in meta:
        lines.append(f"Gmail 提醒: {'已发送' if meta.get('gmail_notified') else '未发送'} ({meta['gmail_notify_detail']})")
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


def list_jobs(limit: int = 20, status: str = "all", notify_tag: str = "", notify_to: str = "") -> str:
    """列出最近的普通命令 Job（按时间倒序，支持按 status / notify_tag / notify_to 筛选）。"""
    if not JOBS_DIR.exists():
        return "暂无普通命令 Job 记录。"
    limit = max(1, min(int(limit), 50))
    status_filter = (status or "all").strip().lower()
    tag_filter = (notify_tag or "").strip().lower()
    to_filter = (notify_to or "").strip().lower()
    job_dirs = sorted((p for p in JOBS_DIR.iterdir() if p.is_dir()), key=lambda p: p.name, reverse=True)
    if not job_dirs:
        return "暂无普通命令 Job 记录。"

    rows: list[str] = []
    for jdir in job_dirs:
        try:
            meta = _refresh_job_meta(jdir)
        except Exception as exc:
            if status_filter == "all" and not tag_filter and not to_filter:
                rows.append(f"- {jdir.name}: 读取失败 ({exc})")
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
        cmd_preview = str(meta.get("note") or meta.get("command", ""))[:80]
        dur_str = security.format_duration(meta.get("duration_sec"))
        tag_disp = cur_tag or "-"
        to_disp = cur_alias or cur_rec or "-"
        lock_disp = f" | lock={meta['resource_lock']}" if meta.get("resource_lock") else ""
        rows.append(
            f"- {meta['job_id']} | {meta['status']} | rc={meta.get('returncode')} | {dur_str} | "
            f"tag={tag_disp} | to={to_disp}{lock_disp} | {cmd_preview}"
        )
        if len(rows) >= limit:
            break

    if not rows:
        return f"未找到符合条件的 Job 记录（status={status_filter}, notify_tag={notify_tag or '*'}, notify_to={notify_to or '*'}）。"
    return security.truncate(f"共展示 {len(rows)} 条 Job 记录（筛选: {status_filter}）：\n" + "\n".join(rows))


def stop_job(job_id: str) -> str:
    """按进程组终止正在运行的后台 Job（支持服务重启后按 meta.json 中 pgid/pid 回退清理）。"""
    clean_id = security.validate_safe_id(job_id, "job_id")
    job_dir = JOBS_DIR / clean_id
    meta_path = job_dir / "meta.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"Job 不存在: {clean_id}")

    pgid_to_kill = 0
    done_event: threading.Event | None = None
    in_memory_proc: subprocess.Popen[Any] | None = None

    with JOB_LOCK:
        proc = JOB_PROCS.get(clean_id)
        if proc is not None and proc.poll() is None:
            _cancel_timer_locked(clean_id)
            JOB_FORCED_STATUS[clean_id] = "stopped"
            pgid_to_kill = proc.pid
            done_event = JOB_EVENTS.get(clean_id)
            in_memory_proc = proc

    if in_memory_proc is not None:
        security.kill_process_group(pgid_to_kill)
        if done_event is not None:
            done_event.wait(timeout=4.0)
        with JOB_LOCK:
            meta, newly_finalized, was_promoted = _finalize_job_locked(
                clean_id, job_dir, in_memory_proc.poll(), forced_status="stopped"
            )
            JOB_EVENTS.pop(clean_id, None)
        if newly_finalized:
            _dispatch_job_notification(clean_id, job_dir, meta, promoted_to_background=was_promoted)
        return f"已终止 Job {clean_id} 及其进程组。"

    # 非内存托管（已结束，或服务重启后的遗留运行中进程）：在锁外调用 _refresh_job_meta，避免死锁
    meta = _refresh_job_meta(job_dir)
    if meta["status"] != "running":
        return f"Job {clean_id} 当前未在运行（状态: {meta['status']}）。"

    pgid = int(meta.get("pgid") or meta.get("pid") or 0)
    security.kill_process_group(pgid)
    with JOB_LOCK:
        meta, newly_finalized, was_promoted = _finalize_job_locked(
            clean_id, job_dir, None, forced_status="stopped"
        )
    if newly_finalized:
        _dispatch_job_notification(clean_id, job_dir, meta, promoted_to_background=was_promoted)
    return f"已终止 Job {clean_id} 及其进程组（按记录 PID={pgid} 清理）。"


def get_job_summary(job_id: str) -> str:
    """供 handoff 模块查询单个 Job 的一行实时摘要。"""
    clean_id = security.validate_safe_id(job_id, "job_id")
    job_dir = JOBS_DIR / clean_id
    try:
        meta = _refresh_job_meta(job_dir)
    except Exception as exc:
        return f"{clean_id}: 无法读取 ({exc})"
    cmd_preview = str(meta.get("command", ""))[:70]
    dur_str = security.format_duration(meta.get("duration_sec"))
    return f"{clean_id} | {meta['status']} | rc={meta.get('returncode')} | {dur_str} | {cmd_preview}"
