"""白名单目录浏览、搜索、读取与安全写入/局部精确编辑。"""

from __future__ import annotations

import difflib
import fnmatch
import os
import tempfile
from pathlib import Path

import security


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
    q_lower = query.strip().lower()
    use_glob = any(ch in q_lower for ch in ("*", "?", "["))

    matches: list[str] = []
    for fpath in security.iter_safe_files(roots):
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
        return f"未找到匹配 '{query}' 的文件。"
    return security.truncate(f"共找到 {len(matches)} 个匹配文件：\n" + "\n".join(matches))


def search_content(keyword: str, root: str = "", max_results: int = 25) -> str:
    if not keyword or not keyword.strip():
        raise ValueError("keyword 不能为空。")
    max_results = max(1, min(max_results, 50))
    roots = security.select_roots(root)
    kw_lower = keyword.strip().lower()
    max_bytes = int(security.RUNTIME_CONFIG.get("max_file_size_mb", 10)) * 1024 * 1024

    results: list[str] = []
    scanned = 0
    for fpath in security.iter_safe_files(roots):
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
        return f"已扫描 {scanned} 个文本文件，未找到包含 '{keyword}' 的内容。"
    return security.truncate(f"已扫描 {scanned} 个文本文件，命中 {len(results)} 个：\n\n" + "\n\n".join(results))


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
