"""白名单目录浏览、搜索、读取与安全写入/局部精确编辑。"""

from __future__ import annotations

import difflib
import fnmatch
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import notify
import security


def _rg_binary() -> str | None:
    return shutil.which("rg")


def _rg_exclude_args() -> list[str]:
    args: list[str] = []
    for d in sorted(security.EXCLUDED_DIRS_LOWER):
        args += ["--glob", f"!{d}/**"]
    for pat in security.EXCLUDED_FILE_PATTERNS:
        args += ["--glob", f"!{pat}"]
    return args


def _search_timeout() -> float:
    return max(3.0, min(float(security.RUNTIME_CONFIG.get("search_timeout_sec", 12)), 30.0))


def list_allowed_roots() -> str:
    lines = [
        f"命令模式: {security.RUNTIME_CONFIG.get('command_mode', 'allowlist')}",
        f"允许写文件: {'是' if security.RUNTIME_CONFIG.get('allow_write_files') else '否（纯只读）'}",
        f"默认同步等待: {security.RUNTIME_CONFIG.get('default_sync_wait_sec', 15)}s | "
        f"后台 Job 最长运行: {security.RUNTIME_CONFIG.get('max_job_runtime_sec', 1800)}s",
        "白名单目录：",
    ]
    for root in security.ALLOWED_ROOTS:
        status = "可用" if root.exists() else "目录不存在"
        lines.append(f"- {root} ({status})")
    ncfg = notify.get_gmail_config()
    aliases, _ = notify.get_allowed_recipients()
    if ncfg.get("enabled"):
        alias_str = ", ".join(sorted(aliases.keys())) if aliases else "(默认收件人)"
        fail_note = "失败必发" if ncfg.get("notify_on_failure", True) else "仅达阈值发"
        proxy_label = notify.redact_proxy_label(notify.resolve_smtp_proxy(ncfg.get("proxy", "auto")))
        lines.append(
            f"Gmail 提醒: 开启 ({fail_note}，Job >= {int(ncfg.get('min_job_duration_sec', 30))}s / "
            f"Agent >= {int(ncfg.get('min_agent_duration_sec', 0))}s | 代理: {proxy_label}) | 可用收件别名: {alias_str}"
        )
        lines.append(
            "主动发信/测试唤醒: 请直接调用 send_gmail_notify 工具（无需写临时脚本或空转等待）；"
            "本地脚本/Agent 可运行 python3 /home/zsw/env/WLSDesk/notify.py --to <别名> --tag <标签> -s \"<标题>\""
        )
    else:
        lines.append("Gmail 提醒: 关闭")
    return "\n".join(lines)


def list_directory(path: str = "", max_depth: int = 2, max_entries: int = 100) -> str:
    max_depth = max(1, min(max_depth, 5))
    max_entries = max(1, min(max_entries, 300))
    roots = security.select_roots(path)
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
            if security.is_excluded_name(entry.name, is_dir=is_dir):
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
                    meta = f"{security.format_size(st.st_size)}, {security.format_mtime(st.st_mtime)}"
                except OSError:
                    meta = "无法读取属性"
                lines.append(f"{indent}[FILE] {entry.name} ({meta})")
                count += 1

    for r in roots:
        lines.append(f"=== {r} ===")
        walk(r, 1)

    if count >= max_entries:
        lines.append(f"\n... [已达到单次列举上限 {max_entries} 条]")
    return security.truncate("\n".join(lines))


def search_files(query: str, root: str = "", max_results: int = 50) -> str:
    if not query or not query.strip():
        raise ValueError("query 不能为空。")
    max_results = max(1, min(max_results, 100))
    roots = security.select_roots(root)
    q_clean = query.strip()
    q_lower = q_clean.lower()
    use_glob = any(ch in q_lower for ch in ("*", "?", "["))
    timeout_sec = _search_timeout()
    deadline = time.monotonic() + timeout_sec
    timed_out = False
    matches: list[str] = []
    seen: set[Path] = set()

    rg_bin = _rg_binary()
    if rg_bin and roots:
        iglob_pat = q_clean if use_glob else f"*{q_clean}*"
        cmd = [
            rg_bin,
            "--files",
            "--hidden",
            "--no-ignore",
            "--color",
            "never",
            *_rg_exclude_args(),
            "--iglob",
            iglob_pat,
            "--",
            *(str(r) for r in roots),
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        killed_flag = {"hit": False}

        def _on_timeout() -> None:
            killed_flag["hit"] = True
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout_sec, _on_timeout)
        timer.daemon = True
        timer.start()
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                raw_path = line.strip()
                if not raw_path:
                    continue
                try:
                    resolved = Path(raw_path).resolve()
                except OSError:
                    continue
                if resolved in seen or not security.is_path_allowed(resolved):
                    continue
                name_lower = resolved.name.lower()
                if not (fnmatch.fnmatch(name_lower, q_lower) if use_glob else (q_lower in name_lower)):
                    continue
                seen.add(resolved)
                try:
                    st = resolved.stat()
                    meta = f"{security.format_size(st.st_size)} | {security.format_mtime(st.st_mtime)}"
                except OSError:
                    meta = ""
                matches.append(f"- {resolved} ({meta})")
                if len(matches) >= max_results:
                    break
        finally:
            timer.cancel()
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except Exception:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            timed_out = killed_flag["hit"]
    else:
        for fpath in security.iter_safe_files(roots):
            if time.monotonic() > deadline:
                timed_out = True
                break
            name_lower = fpath.name.lower()
            if fnmatch.fnmatch(name_lower, q_lower) if use_glob else (q_lower in name_lower):
                try:
                    st = fpath.stat()
                    meta = f"{security.format_size(st.st_size)} | {security.format_mtime(st.st_mtime)}"
                except OSError:
                    meta = ""
                matches.append(f"- {fpath} ({meta})")
                if len(matches) >= max_results:
                    break

    if not matches:
        if timed_out:
            return f"搜索 '{query}' 超过 {int(timeout_sec)}s 时间预算且尚未命中，请指定更具体的 root 子目录后重试。"
        return f"未找到匹配 '{query}' 的文件。"
    suffix = (
        f"\n\n... [搜索达到 {int(timeout_sec)}s 时间预算，已返回部分结果，建议指定更具体的 root 目录]"
        if timed_out
        else ""
    )
    return security.truncate(f"共找到 {len(matches)} 个匹配文件：\n" + "\n".join(matches) + suffix)


def search_content(keyword: str, root: str = "", max_results: int = 25) -> str:
    if not keyword or not keyword.strip():
        raise ValueError("keyword 不能为空。")
    max_results = max(1, min(max_results, 50))
    roots = security.select_roots(root)
    kw_clean = keyword.strip()
    kw_lower = kw_clean.lower()
    max_mb = max(1, int(security.RUNTIME_CONFIG.get("max_file_size_mb", 10)))
    max_bytes = max_mb * 1024 * 1024
    timeout_sec = _search_timeout()
    deadline = time.monotonic() + timeout_sec
    timed_out = False

    rg_bin = _rg_binary()
    if rg_bin and roots:
        cmd = [
            rg_bin,
            "--fixed-strings",
            "--ignore-case",
            "--line-number",
            "--no-heading",
            "--with-filename",
            "--null",
            "--color",
            "never",
            "--hidden",
            "--no-ignore",
            "--max-count",
            "3",
            "--max-filesize",
            f"{max_mb}M",
            *_rg_exclude_args(),
            "--",
            kw_clean,
            *(str(r) for r in roots),
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        killed_flag = {"hit": False}

        def _on_timeout() -> None:
            killed_flag["hit"] = True
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(timeout_sec, _on_timeout)
        timer.daemon = True
        timer.start()

        grouped: dict[Path, list[str]] = {}
        try:
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                if "\x00" not in raw_line:
                    continue
                path_part, rest = raw_line.split("\x00", 1)
                if ":" not in rest:
                    continue
                line_no, content = rest.split(":", 1)
                try:
                    resolved = Path(path_part).resolve()
                except OSError:
                    continue
                if resolved not in grouped:
                    if len(grouped) >= max_results:
                        break
                    if not security.is_path_allowed(resolved):
                        continue
                    grouped[resolved] = []
                if len(grouped[resolved]) < 3:
                    grouped[resolved].append(f"  L{line_no}: {content.strip()[:220]}")
        finally:
            timer.cancel()
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except Exception:
                    try:
                        proc.kill()
                    except OSError:
                        pass
            timed_out = killed_flag["hit"]

        if not grouped:
            if timed_out:
                return f"搜索内容 '{keyword}' 超过 {int(timeout_sec)}s 时间预算且尚未命中，请指定更具体的 root 子目录后重试。"
            return f"未找到包含 '{keyword}' 的内容。"
        blocks = [f"文件: {fp}\n" + "\n".join(hits) for fp, hits in grouped.items()]
        suffix = (
            f"\n\n... [搜索达到 {int(timeout_sec)}s 时间预算，已返回部分结果，建议指定更具体的 root 目录]"
            if timed_out
            else ""
        )
        return security.truncate(f"命中 {len(blocks)} 个文件（rg 加速）：\n\n" + "\n\n".join(blocks) + suffix)

    results: list[str] = []
    scanned = 0
    for fpath in security.iter_safe_files(roots):
        if time.monotonic() > deadline:
            timed_out = True
            break
        try:
            if fpath.stat().st_size > max_bytes:
                continue
            raw = fpath.read_bytes()
            if b"\x00" in raw[:4096]:
                continue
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
        if timed_out:
            return f"已扫描 {scanned} 个文本文件后达到 {int(timeout_sec)}s 超时，未找到 '{keyword}'。"
        return f"已扫描 {scanned} 个文本文件，未找到包含 '{keyword}' 的内容。"
    suffix = f"\n\n... [已达到 {int(timeout_sec)}s 超时预算，返回部分结果]" if timed_out else ""
    return security.truncate(f"已扫描 {scanned} 个文本文件，命中 {len(results)} 个：\n\n" + "\n\n".join(results) + suffix)


def read_file(path: str, start_line: int = 1, max_lines: int = 200) -> str:
    resolved = security.resolve_safe_path(path, must_exist=True)
    if resolved.is_dir():
        raise ValueError(f"目标是目录而非文件: {resolved}，请改用 list_directory。")
    size = resolved.stat().st_size
    max_bytes = int(security.RUNTIME_CONFIG.get("max_file_size_mb", 10)) * 1024 * 1024
    if size > max_bytes:
        raise ValueError(f"文件过大 ({security.format_size(size)})，超过上限。")

    raw = resolved.read_bytes()
    if b"\x00" in raw[:4096]:
        raise ValueError("目标疑似二进制文件，无法作为文本读取。")

    sha_short = security.bytes_sha256_short(raw)
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    total = len(lines)
    s = max(1, start_line)
    e = min(total, s + max(1, max_lines) - 1)
    body = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1))
    header = f"文件: {resolved}\n总行数: {total} | 当前范围: 第 {s}-{e} 行 | sha256: {sha_short}\n\n"
    return security.truncate(header + body)


def write_file(path: str, content: str, mode: str = "overwrite") -> str:
    if not security.RUNTIME_CONFIG.get("allow_write_files", False):
        raise PermissionError(
            "当前为安全只读文件模式（allow_write_files=false）。如需允许写入，请在 config.json 中将其改为 true 并重启服务。"
        )
    if mode not in ("overwrite", "append"):
        raise ValueError("mode 只能为 'overwrite' 或 'append'。")
    resolved = security.resolve_safe_path(path, must_exist=False)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    write_mode = "w" if mode == "overwrite" else "a"
    with resolved.open(write_mode, encoding="utf-8") as f:
        f.write(content)
    return f"已成功写入 ({mode}): {resolved}（{len(content)} 字符）"


def edit_file(path: str, old_text: str, new_text: str, expected_sha256: str = "") -> str:
    """精确局部替换文件内容（要求 old_text 唯一命中，支持 sha256 乐观锁校验并返回 unified diff）。"""
    if not security.RUNTIME_CONFIG.get("allow_write_files", False):
        raise PermissionError(
            "当前为安全只读文件模式（allow_write_files=false）。如需允许写入，请在 config.json 中将其改为 true 并重启服务。"
        )
    if not old_text:
        raise ValueError("old_text 不能为空。如需整文件写入请使用 write_file。")
    if old_text == new_text:
        raise ValueError("new_text 与 old_text 完全相同，无需修改。")

    resolved = security.resolve_safe_path(path, must_exist=True)
    if resolved.is_dir():
        raise ValueError(f"目标是目录而非文件: {resolved}")
    size = resolved.stat().st_size
    max_bytes = int(security.RUNTIME_CONFIG.get("max_file_size_mb", 10)) * 1024 * 1024
    if size > max_bytes:
        raise ValueError(f"文件过大 ({security.format_size(size)})，超过上限。")

    raw = resolved.read_bytes()
    if b"\x00" in raw[:4096]:
        raise ValueError("目标疑似二进制文件，无法进行文本编辑。")

    current_sha = security.bytes_sha256_short(raw)
    exp = (expected_sha256 or "").strip().lower()
    if exp and not current_sha.startswith(exp) and not exp.startswith(current_sha):
        raise ValueError(
            f"文件指纹不匹配（可能已被其他进程修改）：期望 {exp}，当前实际 {current_sha}。请重新 read_file 后再编辑。"
        )

    text = raw.decode("utf-8")
    count = text.count(old_text)
    if count == 0:
        raise ValueError("未在文件中找到完全匹配的 old_text，请核对缩进与换行后重试。")
    if count > 1:
        raise ValueError(f"old_text 在文件中命中 {count} 次，为避免误改已拒绝。请补充更多前后文确保唯一命中。")

    updated_text = text.replace(old_text, new_text, 1)
    updated_bytes = updated_text.encode("utf-8")
    new_sha = security.bytes_sha256_short(updated_bytes)

    # 原子替换写入，保留原文件权限
    orig_mode = resolved.stat().st_mode
    fd, tmp_name = tempfile.mkstemp(dir=str(resolved.parent), prefix=f".{resolved.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as tf:
            tf.write(updated_bytes)
        os.chmod(tmp_path, orig_mode)
        os.replace(tmp_path, resolved)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    diff_lines = list(
        difflib.unified_diff(
            text.splitlines(),
            updated_text.splitlines(),
            fromfile=f"a/{resolved.name}",
            tofile=f"b/{resolved.name}",
            lineterm="",
            n=2,
        )
    )
    if len(diff_lines) > 80:
        diff_block = "\n".join(diff_lines[:80]) + f"\n... [diff 共 {len(diff_lines)} 行，已截断]"
    else:
        diff_block = "\n".join(diff_lines)

    return security.truncate(
        f"已精确编辑: {resolved}\n"
        f"sha256: {current_sha} -> {new_sha}\n\n"
        f"[DIFF]\n{diff_block}"
    )
