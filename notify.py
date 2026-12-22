#!/usr/bin/env python3
"""任务完成与阶段进度 Gmail 通知模块（支持多账号白名单路由、HTTP/SOCKS5 本地代理、失败重试与直连回退，纯标准库实现）。"""

from __future__ import annotations

import argparse
import base64
import datetime
import os
import re
import smtplib
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import security

STATUS_CN = {
    "done": "完成",
    "succeeded": "完成",
    "failed": "失败",
    "timed_out": "超时终止",
    "stopped": "已终止",
}


def get_gmail_config() -> dict[str, Any]:
    raw = security.RUNTIME_CONFIG.get("gmail_notify")
    return raw if isinstance(raw, dict) else {}


def _compact_text(text: str, max_len: int = 360) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


def redact_proxy_label(proxy_url: str) -> str:
    if not proxy_url:
        return "直连"
    parsed = urllib.parse.urlparse(proxy_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or ""
    port = f":{parsed.port}" if parsed.port else ""
    return f"{scheme}://{host}{port}"


def _normalize_proxy_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val or val.lower() in ("direct", "none", "off", "false"):
        return ""
    if "://" not in val:
        val = f"http://{val}"
    return val


def resolve_smtp_proxy(raw_proxy: str | None) -> str:
    """解析 SMTP 代理地址；支持 'auto'（环境变量 -> 系统代理）、'direct'/'' 或显式 HTTP/SOCKS5 URL。"""
    val = ("" if raw_proxy is None else str(raw_proxy)).strip()
    if val.lower() in ("direct", "none", "off", "false", ""):
        return ""
    if val.lower() == "auto":
        for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            env_val = os.environ.get(key, "").strip()
            if env_val:
                return _normalize_proxy_url(env_val)
        try:
            sys_proxies = urllib.request.getproxies()
            for key in ("https", "http", "all"):
                pv = str(sys_proxies.get(key) or "").strip()
                if pv:
                    return _normalize_proxy_url(pv)
        except Exception:
            pass
        return ""
    return _normalize_proxy_url(val)


def get_allowed_recipients() -> tuple[dict[str, str], dict[str, str]]:
    """返回 (alias_lower -> email, email_lower -> alias)。"""
    ncfg = get_gmail_config()
    alias_to_email: dict[str, str] = {}
    email_to_alias: dict[str, str] = {}

    raw_map = ncfg.get("recipients")
    if isinstance(raw_map, dict):
        for k, v in raw_map.items():
            alias = str(k).strip()
            email = str(v).strip()
            if alias and email and "@" in email:
                alias_to_email[alias.lower()] = email
                email_to_alias[email.lower()] = alias

    for key in ("recipient", "sender"):
        email = str(ncfg.get(key) or "").strip()
        if email and "@" in email and email.lower() not in email_to_alias:
            email_to_alias[email.lower()] = ""

    return alias_to_email, email_to_alias


def resolve_gmail_recipient(notify_to: str) -> tuple[str, str]:
    """按 config.json 白名单解析收件人，返回 (email, alias)。不在白名单时拒绝。"""
    ncfg = get_gmail_config()
    alias_to_email, email_to_alias = get_allowed_recipients()
    raw = (notify_to or "").strip()
    if not raw:
        default_email = str(ncfg.get("recipient") or ncfg.get("sender") or "").strip()
        default_alias = email_to_alias.get(default_email.lower(), "") if default_email else ""
        return default_email, default_alias

    key_low = raw.lower()
    if key_low in alias_to_email:
        email = alias_to_email[key_low]
        return email, email_to_alias.get(email.lower(), raw)
    if key_low in email_to_alias:
        return raw, email_to_alias[key_low]

    allowed_aliases = ", ".join(sorted(alias_to_email.keys())) or "(未配置)"
    raise PermissionError(
        f"收件人 '{raw}' 不在 config.json 的 gmail_notify.recipients 白名单内。可用别名: {allowed_aliases}"
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("代理连接在握手期间提前断开")
        buf.extend(chunk)
    return bytes(buf)


def _open_proxied_socket(target_host: str, target_port: int, proxy_url: str, timeout: float) -> socket.socket:
    """通过 HTTP CONNECT 或 SOCKS5 代理建立到目标主机的 TCP 隧道（纯标准库实现）。"""
    parsed = urllib.parse.urlparse(proxy_url)
    scheme = (parsed.scheme or "http").lower()
    proxy_host = parsed.hostname
    proxy_port = parsed.port
    if not proxy_host or not proxy_port:
        raise ValueError(f"无效的 SMTP 代理地址: {redact_proxy_label(proxy_url)}")

    raw = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        if scheme in ("http", "https"):
            if scheme == "https":
                raw = ssl.create_default_context().wrap_socket(raw, server_hostname=proxy_host)
            lines = [
                f"CONNECT {target_host}:{target_port} HTTP/1.1",
                f"Host: {target_host}:{target_port}",
                "Proxy-Connection: Keep-Alive",
            ]
            if parsed.username is not None:
                user = urllib.parse.unquote(parsed.username)
                pwd = urllib.parse.unquote(parsed.password or "")
                token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                lines.append(f"Proxy-Authorization: Basic {token}")
            raw.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = raw.recv(4096)
                if not chunk:
                    raise OSError("HTTP 代理在 CONNECT 响应前关闭连接")
                buf += chunk
                if len(buf) > 16384:
                    raise OSError("HTTP 代理 CONNECT 响应头过长")
            status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            if " 200" not in status_line:
                raise OSError(f"HTTP 代理 CONNECT 失败: {status_line}")
            return raw

        if scheme in ("socks5", "socks5h"):
            has_auth = parsed.username is not None
            methods = b"\x05\x02\x00\x02" if has_auth else b"\x05\x01\x00"
            raw.sendall(methods)
            ver, method = _recv_exact(raw, 2)
            if ver != 0x05:
                raise OSError(f"SOCKS5 代理版本异常: {ver}")
            if method == 0x02:
                user_b = urllib.parse.unquote(parsed.username or "").encode("utf-8")
                pwd_b = urllib.parse.unquote(parsed.password or "").encode("utf-8")
                raw.sendall(bytes([0x01, len(user_b)]) + user_b + bytes([len(pwd_b)]) + pwd_b)
                aver, status = _recv_exact(raw, 2)
                if aver != 0x01 or status != 0x00:
                    raise OSError("SOCKS5 代理认证失败")
            elif method != 0x00:
                raise OSError(f"SOCKS5 代理不支持的认证方式: {method}")

            host_b = target_host.encode("idna")
            if len(host_b) > 255:
                raise ValueError("目标域名过长")
            req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + int(target_port).to_bytes(2, "big")
            raw.sendall(req)
            rep_hdr = _recv_exact(raw, 4)
            if rep_hdr[0] != 0x05 or rep_hdr[1] != 0x00:
                raise OSError(f"SOCKS5 代理 CONNECT 失败 (REP=0x{rep_hdr[1]:02x})")
            atyp = rep_hdr[3]
            if atyp == 0x01:
                _recv_exact(raw, 4 + 2)
            elif atyp == 0x04:
                _recv_exact(raw, 16 + 2)
            elif atyp == 0x03:
                dlen = _recv_exact(raw, 1)[0]
                _recv_exact(raw, dlen + 2)
            else:
                raise OSError(f"SOCKS5 未知地址类型: {atyp}")
            return raw

        raise ValueError(f"不支持的 SMTP 代理协议: {scheme}（仅支持 http/https/socks5/socks5h）")
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise


class _ProxySMTP(smtplib.SMTP):
    def __init__(self, host: str, port: int, proxy_url: str, timeout: float = 20.0) -> None:
        self._proxy_url = proxy_url
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return _open_proxied_socket(host, port, self._proxy_url, timeout)


class _ProxySMTP_SSL(smtplib.SMTP_SSL):
    def __init__(
        self,
        host: str,
        port: int,
        proxy_url: str,
        timeout: float = 20.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self._proxy_url = proxy_url
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        sock = _open_proxied_socket(host, port, self._proxy_url, timeout)
        try:
            return self.context.wrap_socket(sock, server_hostname=host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


def send_gmail(
    subject: str,
    body: str,
    recipient: str = "",
    recipient_alias: str = "",
) -> tuple[bool, str]:
    """同步发送一条 Gmail 通知，返回 (ok, detail)。绝不抛出未捕获异常。"""
    ncfg = get_gmail_config()
    if not ncfg.get("enabled", False):
        return False, "gmail_notify 未启用"

    sender = str(ncfg.get("sender") or "").strip()
    app_password = re.sub(r"\s+", "", str(ncfg.get("app_password") or ""))
    target_email = (recipient or str(ncfg.get("recipient") or sender)).strip()
    if not sender or not app_password or not target_email:
        return False, "gmail_notify 缺少 sender / app_password / recipient 配置"

    smtp_host = str(ncfg.get("smtp_host") or "smtp.gmail.com").strip()
    smtp_port = int(ncfg.get("smtp_port", 465))
    timeout_sec = max(5.0, float(ncfg.get("timeout_sec", 20)))
    retry_count = max(1, min(int(ncfg.get("retry_count", 3)), 5))
    retry_delay = max(1.0, min(float(ncfg.get("retry_delay_sec", 3)), 15.0))
    proxy_url = resolve_smtp_proxy(ncfg.get("proxy", "auto"))

    recipient_label = f"{recipient_alias} ({target_email})" if recipient_alias else target_email

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = target_email
    msg["Subject"] = subject
    msg.set_content(body, subtype="plain", charset="utf-8")

    ssl_ctx = ssl.create_default_context()
    attempts: list[str] = [proxy_url] * retry_count
    tried_direct_fallback = False
    last_exc: Exception | None = None
    last_route = redact_proxy_label(proxy_url)

    idx = 0
    while idx < len(attempts):
        use_proxy = attempts[idx]
        route_label = f"via {redact_proxy_label(use_proxy)}" if use_proxy else "direct"
        last_route = route_label
        try:
            if smtp_port == 587:
                smtp = (
                    _ProxySMTP(smtp_host, smtp_port, use_proxy, timeout=timeout_sec)
                    if use_proxy
                    else smtplib.SMTP(smtp_host, smtp_port, timeout=timeout_sec)
                )
                with smtp:
                    smtp.ehlo()
                    smtp.starttls(context=ssl_ctx)
                    smtp.ehlo()
                    smtp.login(sender, app_password)
                    smtp.send_message(msg)
            else:
                smtp = (
                    _ProxySMTP_SSL(smtp_host, smtp_port, use_proxy, timeout=timeout_sec, context=ssl_ctx)
                    if use_proxy
                    else smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=timeout_sec, context=ssl_ctx)
                )
                with smtp:
                    smtp.login(sender, app_password)
                    smtp.send_message(msg)
            return True, f"已发送 Gmail 提醒至 {recipient_label} ({route_label})"
        except smtplib.SMTPAuthenticationError as exc:
            return False, f"Gmail 鉴权失败 ({route_label}): {exc}"
        except Exception as exc:
            last_exc = exc
            if use_proxy and isinstance(exc, ConnectionRefusedError) and not tried_direct_fallback and idx == len(attempts) - 1:
                tried_direct_fallback = True
                attempts.append("")
            idx += 1
            if idx < len(attempts):
                time.sleep(retry_delay)

    return False, f"Gmail 提醒发送失败（重试 {retry_count} 次，路径={last_route}）: {last_exc}"


def _dispatch_gmail_async(
    subject: str,
    body: str,
    recipient: str,
    recipient_alias: str,
    *,
    meta_note: str = "",
    on_done: Callable[[bool, str], None] | None = None,
) -> None:
    def _worker() -> None:
        ok, detail = send_gmail(
            subject=subject,
            body=body,
            recipient=recipient,
            recipient_alias=recipient_alias,
        )
        if meta_note:
            detail = f"{detail}（{meta_note}）"
        if not ok and detail != "gmail_notify 未启用":
            print(f"[WslDesk gmail_notify] 推送失败: {detail}", file=sys.stderr, flush=True)
        if on_done is not None:
            try:
                on_done(ok, detail)
            except Exception as exc:
                print(f"[WslDesk gmail_notify] 回调写入失败: {exc}", file=sys.stderr, flush=True)

    t = threading.Thread(target=_worker, name="wsldesk-gmail-notify", daemon=True)
    t.start()


def build_job_email(meta: dict[str, Any], tail_log: str = "") -> tuple[str, str]:
    ncfg = get_gmail_config()
    prefix = str(ncfg.get("subject_prefix") or "[WslDesk-Done]").strip()
    status = str(meta.get("status", "unknown"))
    status_cn = STATUS_CN.get(status, status)
    dur_str = security.format_duration(meta.get("duration_sec"))
    job_id = str(meta.get("job_id", "-"))
    tag = str(meta.get("notify_tag") or "").strip()
    subject_tag = f"{prefix}[{tag}]" if tag else prefix
    subject = f"{subject_tag} job:{job_id} | {status_cn} ({dur_str})"

    recipient = str(meta.get("recipient") or ncfg.get("recipient") or ncfg.get("sender") or "").strip()
    alias = str(meta.get("recipient_alias") or "").strip()
    recipient_label = f"{alias} ({recipient})" if alias else (recipient or "-")
    lock_name = str(meta.get("resource_lock") or "").strip()
    note_text = str(meta.get("note") or "").strip()

    lines = ["WslDesk 后台命令 Job 已结束", ""]
    if note_text:
        lines.extend(["--- 接力备注 ---", note_text, ""])
    lines.append(f"- job_id: {job_id}")
    if tag:
        lines.append(f"- notify_tag: {tag}")
    lines.append(f"- 收件人: {recipient_label}")
    if lock_name:
        lines.append(f"- 资源锁: {lock_name}")
    lines.extend(
        [
            f"- 状态: {status} ({status_cn})",
            f"- 退出码: {meta.get('returncode')}",
            f"- 耗时: {dur_str}",
            f"- 工作目录: {meta.get('cwd', '-')}",
            f"- 命令: {meta.get('command', '-')}",
        ]
    )
    if tail_log.strip():
        lines.extend(["", "--- 最近日志 ---", tail_log.strip()[:4000]])
    return subject, "\n".join(lines) + "\n"


def notify_job_finished(
    meta: dict[str, Any],
    *,
    promoted_to_background: bool = False,
    tail_log: str = "",
    on_done: Callable[[bool, str], None] | None = None,
) -> tuple[bool, str]:
    """按配置决定是否异步发送 Job Gmail 通知，返回 (dispatched, reason)。"""
    ncfg = get_gmail_config()
    if not ncfg.get("enabled", False):
        return False, "config.json 未开启 gmail_notify"
    if not meta.get("notify_gmail", True):
        return False, "本次任务关闭了邮件提醒"

    status = str(meta.get("status", ""))
    if status == "stopped" and not ncfg.get("notify_on_stop", False):
        return False, "任务已手动终止，未发送邮件"

    min_sec = float(ncfg.get("min_job_duration_sec", 30))
    notify_on_failure = bool(ncfg.get("notify_on_failure", True))
    dur = float(meta.get("duration_sec") or 0.0)
    is_failure = status in ("failed", "timed_out")
    is_promoted = promoted_to_background or bool(meta.get("promoted_to_background"))

    should_send = is_promoted or dur >= min_sec
    meta_note = ""
    if is_failure and is_promoted and dur < min_sec and notify_on_failure:
        meta_note = "失败立即提醒"
    elif is_failure and not is_promoted and dur < min_sec and not notify_on_failure:
        should_send = False

    if not should_send:
        if not is_promoted and dur < min_sec:
            return False, f"短同步命令耗时 {dur:.1f}s 未超过提醒阈值 {min_sec:.0f}s"
        return False, f"耗时 {dur:.1f}s 未超过提醒阈值 {min_sec:.0f}s"

    subject, body = build_job_email(meta, tail_log=tail_log)
    recipient = str(meta.get("recipient") or ncfg.get("recipient") or ncfg.get("sender") or "").strip()
    recipient_alias = str(meta.get("recipient_alias") or "").strip()
    _dispatch_gmail_async(
        subject=subject,
        body=body,
        recipient=recipient,
        recipient_alias=recipient_alias,
        meta_note=meta_note,
        on_done=on_done,
    )
    return True, "正在异步发送 Gmail 提醒"


def build_agent_email(
    meta: dict[str, Any],
    parsed: dict[str, Any] | None = None,
    git_summary: str = "",
) -> tuple[str, str]:
    ncfg = get_gmail_config()
    prefix = str(ncfg.get("subject_prefix") or "[WslDesk-Done]").strip()
    status = str(meta.get("status", "unknown"))
    status_cn = STATUS_CN.get(status, status)
    agent = str(meta.get("agent", "agent"))
    dur_str = security.format_duration(meta.get("duration_sec"))
    task_id = str(meta.get("task_id", "-"))
    tag = str(meta.get("notify_tag") or "").strip()
    subject_tag = f"{prefix}[{tag}]" if tag else prefix
    subject = f"{subject_tag} {agent}:{task_id} | {status_cn} ({dur_str})"

    recipient = str(meta.get("recipient") or ncfg.get("recipient") or ncfg.get("sender") or "").strip()
    alias = str(meta.get("recipient_alias") or "").strip()
    recipient_label = f"{alias} ({recipient})" if alias else (recipient or "-")
    lock_name = str(meta.get("resource_lock") or "").strip()
    note_text = str(meta.get("note") or "").strip()
    sid = str(meta.get("session_id") or "").strip()

    lines = [f"WslDesk 本地 Agent 任务已结束 ({agent})", ""]
    if note_text:
        lines.extend(["--- 接力备注 ---", note_text, ""])
    lines.append(f"- task_id: {task_id}")
    lines.append(f"- agent: {agent}")
    if tag:
        lines.append(f"- notify_tag: {tag}")
    if sid:
        lines.append(f"- 可续聊 session_id: {sid}")
    lines.append(f"- 收件人: {recipient_label}")
    if lock_name:
        lines.append(f"- 资源锁: {lock_name}")
    lines.extend(
        [
            f"- 状态: {status} ({status_cn})",
            f"- 退出码: {meta.get('returncode')}",
            f"- 耗时: {dur_str}",
            f"- 工作目录: {meta.get('cwd', '-')}",
        ]
    )
    prompt_preview = _compact_text(str(meta.get("prompt_preview", "")), 200)
    if prompt_preview:
        lines.append(f"- 任务摘要: {prompt_preview}")

    if parsed:
        errors = parsed.get("errors") or []
        resp = str(parsed.get("response") or "").strip()
        if errors:
            lines.extend(["", "--- 错误信息 ---", "\n".join(f"- {_compact_text(str(e), 360)}" for e in errors[:5])])
        if resp:
            excerpt = resp if len(resp) <= 1800 else resp[:1800] + "\n... [完整回复请调用 get_agent_task 查看]"
            lines.extend(["", "--- Agent 回复摘要 ---", excerpt])

    if git_summary.strip():
        lines.extend(["", "--- 工作区变更 (git status --short) ---", git_summary.strip()])

    return subject, "\n".join(lines) + "\n"


def notify_agent_finished(
    meta: dict[str, Any],
    *,
    parsed: dict[str, Any] | None = None,
    git_summary: str = "",
    on_done: Callable[[bool, str], None] | None = None,
) -> tuple[bool, str]:
    """按配置决定是否异步发送 Agent Gmail 通知，返回 (dispatched, reason)。"""
    ncfg = get_gmail_config()
    if not ncfg.get("enabled", False):
        return False, "config.json 未开启 gmail_notify"
    if not meta.get("notify_gmail", True):
        return False, "本次任务关闭了邮件提醒"

    status = str(meta.get("status", ""))
    if status == "stopped" and not ncfg.get("notify_on_stop", False):
        return False, "任务已手动终止，未发送邮件"

    min_sec = float(ncfg.get("min_agent_duration_sec", 0))
    notify_on_failure = bool(ncfg.get("notify_on_failure", True))
    dur = float(meta.get("duration_sec") or 0.0)
    is_failure = status in ("failed", "timed_out")

    should_send = dur >= min_sec or (is_failure and notify_on_failure)
    if not should_send:
        return False, f"耗时 {dur:.1f}s 未超过提醒阈值 {min_sec:.0f}s"

    meta_note = "失败立即提醒" if (is_failure and dur < min_sec and notify_on_failure) else ""
    subject, body = build_agent_email(meta, parsed=parsed, git_summary=git_summary)
    recipient = str(meta.get("recipient") or ncfg.get("recipient") or ncfg.get("sender") or "").strip()
    recipient_alias = str(meta.get("recipient_alias") or "").strip()
    _dispatch_gmail_async(
        subject=subject,
        body=body,
        recipient=recipient,
        recipient_alias=recipient_alias,
        meta_note=meta_note,
        on_done=on_done,
    )
    return True, "正在异步发送 Gmail 提醒"


_MAX_CLI_BODY_BYTES = 65536
_MAX_CUSTOM_BODY_CHARS = 12000


def _sanitize_header_text(raw: str, max_len: int = 160) -> str:
    return re.sub(r"[\r\n]+", " ", (raw or "").strip())[:max_len].strip()


def build_custom_email(
    subject: str,
    body: str = "",
    *,
    notify_tag: str = "",
    stage: str = "",
    status: str = "progress",
    note: str = "",
    recipient: str = "",
    recipient_alias: str = "",
    cwd: str = "",
    source_id: str = "",
) -> tuple[str, str]:
    """构建阶段进度/自定义 Gmail 提醒邮件，主题与 Job/Agent 保持一致以复用同一过滤规则。"""
    ncfg = get_gmail_config()
    prefix = str(ncfg.get("subject_prefix") or "[WslDesk-Done]").strip()
    tag = security.normalize_notify_tag(notify_tag)
    stage_clean = re.sub(r"[\r\n\[\]]+", "", (stage or "").strip())[:40].strip()
    status_clean = _sanitize_header_text(status or "progress", 32) or "progress"
    status_cn = STATUS_CN.get(status_clean, status_clean)
    note_text = security.normalize_note(note)
    title = _sanitize_header_text(subject, 160)

    if stage_clean:
        if not title:
            title = f"阶段进度: {stage_clean}"
        elif f"[{stage_clean}]" not in title:
            title = f"[{stage_clean}] {title}"
    if not title:
        title = "阶段进度提醒"

    if title.startswith(prefix):
        if tag and f"[{tag}]" not in title:
            rest = title[len(prefix) :]
            full_subject = f"{prefix}[{tag}]{rest}"
        else:
            full_subject = title
    else:
        subject_tag = f"{prefix}[{tag}]" if tag else prefix
        full_subject = f"{subject_tag} {title}"

    recipient_email = (recipient or str(ncfg.get("recipient") or ncfg.get("sender") or "")).strip()
    recipient_label = f"{recipient_alias} ({recipient_email})" if recipient_alias else (recipient_email or "-")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = ["WslDesk 阶段进度提醒", ""]
    if note_text:
        lines.extend(["--- 接力备注 ---", note_text, ""])
    if stage_clean:
        lines.append(f"- 阶段: {stage_clean}")
    lines.append(f"- 状态: {status_clean}" + (f" ({status_cn})" if status_cn != status_clean else ""))
    if tag:
        lines.append(f"- notify_tag: {tag}")
    if source_id:
        lines.append(f"- 关联任务: {source_id}")
    lines.append(f"- 收件人: {recipient_label}")
    if cwd:
        lines.append(f"- 工作目录: {cwd}")
    lines.append(f"- 时间: {now_str}")

    body_text = (body or "").strip()
    if body_text:
        total_len = len(body_text)
        if total_len > _MAX_CUSTOM_BODY_CHARS:
            body_text = body_text[:_MAX_CUSTOM_BODY_CHARS] + f"\n... [正文已截断，原长度 {total_len} 字符]"
        lines.extend(["", "--- 详细内容 ---", body_text])

    return full_subject, "\n".join(lines) + "\n"


def send_custom_gmail(
    subject: str,
    body: str = "",
    *,
    notify_to: str = "",
    notify_tag: str = "",
    stage: str = "",
    status: str = "progress",
    note: str = "",
    cwd: str = "",
    source_id: str = "",
    dry_run: bool = False,
) -> tuple[bool, str, str, str]:
    """按 config.json 白名单发送阶段进度邮件，返回 (ok, detail, full_subject, full_body)。"""
    recipient, alias = resolve_gmail_recipient(notify_to)
    full_subject, full_body = build_custom_email(
        subject=subject,
        body=body,
        notify_tag=notify_tag,
        stage=stage,
        status=status,
        note=note,
        recipient=recipient,
        recipient_alias=alias,
        cwd=cwd,
        source_id=source_id,
    )
    recipient_label = f"{alias} ({recipient})" if alias else (recipient or "-")
    if dry_run:
        return True, f"dry-run: 目标收件人 {recipient_label}", full_subject, full_body

    ok, detail = send_gmail(
        subject=full_subject,
        body=full_body,
        recipient=recipient,
        recipient_alias=alias,
    )
    return ok, detail, full_subject, full_body


def _is_sensitive_body_path(resolved: Path) -> bool:
    if resolved in security.PROTECTED_CONFIG_PATHS:
        return True
    resolved_str = str(resolved).lower()
    for sensitive in ("/.ssh", "/.gnupg", "/.aws", "/etc/shadow"):
        if sensitive in resolved_str:
            return True
    name_low = resolved.name.lower()
    if name_low in ("id_rsa", "id_ed25519", ".env") or name_low.startswith(".env."):
        return True
    return False


def _read_cli_body_file(raw_path: str) -> str:
    if raw_path == "-":
        return sys.stdin.read(_MAX_CLI_BODY_BYTES)
    resolved = Path(os.path.expandvars(raw_path)).expanduser().resolve()
    if _is_sensitive_body_path(resolved):
        raise PermissionError(f"拒绝读取受保护或敏感文件: {raw_path}")
    if not resolved.is_file():
        raise ValueError(f"body-file 不存在或不是普通文件: {raw_path}")
    with resolved.open("rb") as f:
        raw = f.read(_MAX_CLI_BODY_BYTES)
    return raw.decode("utf-8", errors="replace")


def _detect_source_id() -> str:
    task_id = (os.environ.get("WSLDESK_TASK_ID") or "").strip()
    if task_id:
        return f"agent_task:{task_id}"
    job_id = (os.environ.get("WSLDESK_JOB_ID") or "").strip()
    if job_id:
        return f"job:{job_id}"
    return ""


def cli_main(argv: list[str] | None = None) -> int:
    """notify.py 命令行入口：供本地脚本 / agy / codex 复用 config.json 主动唤醒 Gemini。"""
    if not security.RUNTIME_CONFIG:
        security.load_config(security.BASE_DIR / "config.json")

    parser = argparse.ArgumentParser(
        prog="notify.py",
        description="复用 WslDesk config.json（白名单路由 + 代理）向指定 Gemini 邮箱发送阶段进度提醒。",
    )
    parser.add_argument(
        "--to",
        default=os.environ.get("WSLDESK_NOTIFY_TO", ""),
        help="收件人别名或白名单邮箱（默认读 WSLDESK_NOTIFY_TO，留空用默认收件人）",
    )
    parser.add_argument(
        "--tag",
        default=os.environ.get("WSLDESK_NOTIFY_TAG", ""),
        help="主题标签（如对话规则标识，默认读 WSLDESK_NOTIFY_TAG）",
    )
    parser.add_argument("-s", "--subject", default="", help="邮件标题（自动拼接 [WslDesk-Done][tag] 前缀）")
    parser.add_argument("-b", "--body", default="", help="正文文本")
    parser.add_argument("-f", "--body-file", default="", help="从文件或 '-' (stdin) 读取正文（最多 64KB）")
    parser.add_argument("--stage", default="", help="阶段名称（如 'Phase 2'、'Epoch 10'）")
    parser.add_argument("--status", default="progress", help="状态标签（默认 progress，可填 done/failed/warning 等）")
    parser.add_argument("--note", default="", help="简短接力备注（放在正文顶部）")
    parser.add_argument("--cwd", default=os.getcwd(), help="工作目录展示（默认当前目录）")
    parser.add_argument("--list-recipients", action="store_true", help="安全列出白名单收件人与代理状态后退出")
    parser.add_argument("--dry-run", action="store_true", help="仅校验白名单并预览邮件，不实际连接 SMTP")

    args = parser.parse_args(argv)

    if args.list_recipients:
        ncfg = get_gmail_config()
        enabled = bool(ncfg.get("enabled", False))
        default_rec = str(ncfg.get("recipient") or ncfg.get("sender") or "").strip() or "(未配置)"
        proxy_label = redact_proxy_label(resolve_smtp_proxy(ncfg.get("proxy", "auto")))
        alias_to_email, _ = get_allowed_recipients()
        print(f"gmail_notify: {'已启用' if enabled else '未启用'}")
        print(f"default_recipient: {default_rec}")
        print(f"smtp_proxy: {proxy_label}")
        print("allowed_recipients:")
        if alias_to_email:
            for alias in sorted(alias_to_email):
                print(f"  - {alias}: {alias_to_email[alias]}")
        else:
            print("  (未配置别名)")
        return 0

    body_parts: list[str] = []
    if args.body:
        body_parts.append(args.body)
    try:
        if args.body_file:
            file_text = _read_cli_body_file(args.body_file)
            if file_text:
                body_parts.append(file_text)
        elif not args.body and not sys.stdin.isatty():
            stdin_text = sys.stdin.read(_MAX_CLI_BODY_BYTES)
            if stdin_text:
                body_parts.append(stdin_text)
    except (PermissionError, ValueError, OSError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    combined_body = "\n\n".join(part for part in body_parts if part)

    try:
        ok, detail, full_subject, full_body = send_custom_gmail(
            subject=args.subject,
            body=combined_body,
            notify_to=args.to,
            notify_tag=args.tag,
            stage=args.stage,
            status=args.status,
            note=args.note,
            cwd=args.cwd,
            source_id=_detect_source_id(),
            dry_run=bool(args.dry_run),
        )
    except (PermissionError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(detail)
        print(f"Subject: {full_subject}")
        print("--- Body Preview ---")
        print(full_body, end="" if full_body.endswith("\n") else "\n")
        return 0

    if ok:
        print(detail)
        print(f"Subject: {full_subject}")
        return 0

    print(f"[ERROR] {detail}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(cli_main())
