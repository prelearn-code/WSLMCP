"""任务完成异步通知模块（支持 Telegram / 飞书 / ntfy / Bark / 通用 Webhook，纯标准库实现）。"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from typing import Any

import security

STATUS_EMOJI = {
    "done": "✅",
    "failed": "❌",
    "timed_out": "⏱",
    "stopped": "🛑",
}


def get_notify_config() -> dict[str, Any]:
    raw = security.RUNTIME_CONFIG.get("notify")
    return raw if isinstance(raw, dict) else {}


def _compact_text(text: str, max_len: int = 360) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def send_message(
    text: str,
    title: str = "WslDesk",
    priority: str = "default",
    payload_extra: dict[str, Any] | None = None,
    timeout_sec: float = 8.0,
) -> tuple[bool, str]:
    """同步发送一条通知，返回 (ok, detail)。绝不抛出未捕获异常。"""
    cfg = get_notify_config()
    if not cfg.get("enabled", False):
        return False, "notify disabled"

    provider = str(cfg.get("provider", "telegram")).strip().lower()
    url = str(cfg.get("url", "")).strip()
    body_text = text[:3900]

    try:
        if provider == "telegram":
            token = str(cfg.get("telegram_bot_token", "")).strip()
            chat_id = str(cfg.get("telegram_chat_id", "")).strip()
            if not token or not chat_id:
                return False, "telegram_bot_token or telegram_chat_id missing"
            endpoint = url or f"https://api.telegram.org/bot{token}/sendMessage"
            data = json.dumps(
                {
                    "chat_id": chat_id,
                    "text": body_text,
                    "disable_web_page_preview": True,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
        elif provider == "feishu":
            if not url:
                return False, "feishu webhook url missing"
            endpoint = url
            data = json.dumps(
                {"msg_type": "text", "content": {"text": body_text}},
                ensure_ascii=False,
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
        elif provider == "ntfy":
            if not url:
                return False, "ntfy url missing"
            endpoint = url
            data = body_text.encode("utf-8")
            headers = {
                "Content-Type": "text/plain; charset=utf-8",
                "Title": title,
                "Priority": priority,
            }
        elif provider == "bark":
            if not url:
                return False, "bark url missing"
            endpoint = url
            data = json.dumps(
                {"title": title, "body": body_text},
                ensure_ascii=False,
            ).encode("utf-8")
            headers = {"Content-Type": "application/json"}
        elif provider == "generic":
            if not url:
                return False, "generic webhook url missing"
            endpoint = url
            payload: dict[str, Any] = {"title": title, "text": body_text}
            if payload_extra:
                payload.update(payload_extra)
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers = {"Content-Type": "application/json"}
        else:
            return False, f"unsupported notify provider: {provider}"

        req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            status_code = getattr(resp, "status", 200)
            resp_body = resp.read(512).decode("utf-8", errors="replace")
            if 200 <= int(status_code) < 300:
                return True, f"HTTP {status_code}: {resp_body[:160]}"
            return False, f"HTTP {status_code}: {resp_body[:160]}"
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(256).decode("utf-8", errors="replace")
        except Exception:
            pass
        return False, f"HTTPError {exc.code}: {err_body or exc.reason}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _dispatch_async(
    text: str,
    title: str,
    priority: str = "default",
    payload_extra: dict[str, Any] | None = None,
) -> None:
    def _worker() -> None:
        ok, detail = send_message(
            text=text,
            title=title,
            priority=priority,
            payload_extra=payload_extra,
        )
        if not ok and detail != "notify disabled":
            print(f"[WslDesk notify] 推送失败: {detail}", file=sys.stderr, flush=True)

    t = threading.Thread(target=_worker, name="wsldesk-notify", daemon=True)
    t.start()


def build_job_notification_text(meta: dict[str, Any]) -> str:
    status = str(meta.get("status", "unknown"))
    emoji = STATUS_EMOJI.get(status, "ℹ️")
    dur = security.format_duration(meta.get("duration_sec"))
    rc = meta.get("returncode")
    cmd_preview = _compact_text(str(meta.get("command", "")), 160)
    return "\n".join(
        [
            f"[WslDesk] {emoji} 后台命令结束 ({status})",
            f"job_id: {meta.get('job_id', '-')}",
            f"状态: {status} (rc={rc}) | 耗时: {dur}",
            f"目录: {meta.get('cwd', '-')}",
            f"命令: {cmd_preview}",
        ]
    )


def notify_job_finished(meta: dict[str, Any], promoted_to_background: bool = False) -> bool:
    """按配置阈值决定是否异步发送 Job 结束通知，返回是否触发发送。"""
    cfg = get_notify_config()
    if not cfg.get("enabled", False):
        return False
    status = str(meta.get("status", ""))
    if status == "stopped" and not cfg.get("notify_on_stop", False):
        return False

    min_sec = float(cfg.get("min_job_duration_sec", 30))
    dur = float(meta.get("duration_sec") or 0.0)
    if not promoted_to_background and dur < min_sec:
        return False

    text = build_job_notification_text(meta)
    priority = "high" if status in ("failed", "timed_out") else "default"
    _dispatch_async(
        text=text,
        title=f"WslDesk Job {status}",
        priority=priority,
        payload_extra={"event": "job.finished", "meta": meta},
    )
    return True


def build_agent_notification_text(meta: dict[str, Any], parsed: dict[str, Any] | None = None) -> str:
    status = str(meta.get("status", "unknown"))
    emoji = STATUS_EMOJI.get(status, "ℹ️")
    agent = str(meta.get("agent", "agent"))
    dur = security.format_duration(meta.get("duration_sec"))
    rc = meta.get("returncode")

    lines = [
        f"[WslDesk] {emoji} Agent 任务结束 ({agent})",
        f"task_id: {meta.get('task_id', '-')}",
        f"状态: {status} (rc={rc}) | 耗时: {dur}",
        f"目录: {meta.get('cwd', '-')}",
    ]
    sid = str(meta.get("session_id") or "").strip()
    if sid:
        lines.append(f"session_id: {sid}")
    prompt_preview = _compact_text(str(meta.get("prompt_preview", "")), 140)
    if prompt_preview:
        lines.append(f"任务: {prompt_preview}")

    if parsed:
        errors = parsed.get("errors") or []
        resp = str(parsed.get("response") or "").strip()
        if errors:
            lines.append(f"错误: {_compact_text('; '.join(str(e) for e in errors[:3]), 280)}")
        elif resp:
            lines.append(f"摘要: {_compact_text(resp, 320)}")

    return "\n".join(lines)


def notify_agent_finished(meta: dict[str, Any], parsed: dict[str, Any] | None = None) -> bool:
    """按配置决定是否异步发送 Agent 结束通知，返回是否触发发送。"""
    cfg = get_notify_config()
    if not cfg.get("enabled", False):
        return False
    status = str(meta.get("status", ""))
    if status == "stopped" and not cfg.get("notify_on_stop", False):
        return False

    min_sec = float(cfg.get("min_agent_duration_sec", 0))
    dur = float(meta.get("duration_sec") or 0.0)
    if dur < min_sec:
        return False

    text = build_agent_notification_text(meta, parsed=parsed)
    priority = "high" if status in ("failed", "timed_out") else "default"
    _dispatch_async(
        text=text,
        title=f"WslDesk Agent {status}",
        priority=priority,
        payload_extra={"event": "agent.finished", "meta": meta},
    )
    return True
