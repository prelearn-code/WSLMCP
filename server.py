"""
WSL Ubuntu 本地控制 MCP 服务端 (WslDesk)
- 基于官方 mcp>=2.0.0 SDK (MCPServer)，原生支持 Streamable HTTP 与 stdio
- 默认端口 8766（避免与 Windows 只读 MCP 的 8765 冲突）
- 支持目录白名单、敏感路径硬拦截、受控命令自动转后台长任务 Job、带 diff 的精确局部编辑、
  本地 agy/codex Agent 异步调度（含边界等待），以及轻量级跨对话任务交接
"""

from __future__ import annotations

import argparse
import base64
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import Icon, ToolAnnotations
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response

import agents
import files
import handoff
import jobs
import notify
import security

_RO_ANNOTATIONS = ToolAnnotations(read_only_hint=True, destructive_hint=False)
_WRITE_ANNOTATIONS = ToolAnnotations(read_only_hint=False, destructive_hint=False)
_EXEC_ANNOTATIONS = ToolAnnotations(read_only_hint=False, destructive_hint=True)

def _find_public_host(config_path: Path) -> str:
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
        for h in raw.get("allowed_hosts") or []:
            hs = str(h).strip()
            if hs and not hs.startswith(("127.", "localhost", "::1", "[::1]")):
                return hs
    except Exception:
        pass
    return ""


def _load_server_icons() -> tuple[list[Icon], dict[str, tuple[bytes, str]]]:
    base_dir = Path(__file__).resolve().parent
    static_dir = base_dir / "static"
    pub_host = _find_public_host(base_dir / "config.json")
    assets: dict[str, tuple[bytes, str]] = {}
    icons: list[Icon] = []

    png_path = static_dir / "favicon.png"
    if png_path.is_file():
        png_bytes = png_path.read_bytes()
        assets["favicon.png"] = (png_bytes, "image/png")
        png_src = (
            f"https://{pub_host}/favicon.png"
            if pub_host
            else "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")
        )
        icons.append(Icon(src=png_src, mime_type="image/png", sizes=["128x128"]))

    svg_path = static_dir / "favicon.svg"
    if svg_path.is_file():
        svg_bytes = svg_path.read_bytes()
        assets["favicon.svg"] = (svg_bytes, "image/svg+xml")
        svg_src = (
            f"https://{pub_host}/favicon.svg"
            if pub_host
            else "data:image/svg+xml;base64," + base64.b64encode(svg_bytes).decode("ascii")
        )
        icons.append(Icon(src=svg_src, mime_type="image/svg+xml", sizes=["any"]))

    ico_path = static_dir / "favicon.ico"
    if ico_path.is_file():
        assets["favicon.ico"] = (ico_path.read_bytes(), "image/x-icon")

    return icons, assets


_SERVER_ICONS, _STATIC_ASSETS = _load_server_icons()
_CACHE_HEADERS = {"Cache-Control": "public, max-age=86400"}
_INDEX_HTML = (
    "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
    "<title>WslDesk MCP</title>"
    "<link rel='icon' href='/favicon.ico' type='image/x-icon'>"
    "<link rel='icon' href='/favicon.svg' type='image/svg+xml'>"
    "<link rel='apple-touch-icon' href='/apple-touch-icon.png'>"
    "</head><body>WslDesk MCP Server</body></html>"
)

mcp = MCPServer(
    name="WslDesk",
    title="WslDesk",
    icons=_SERVER_ICONS or None,
    description=(
        "安全受控地查看 WSL Ubuntu 系统状态、读写/精确编辑白名单项目文件、"
        "执行受控 Linux 命令（支持长任务自动转后台与增量观察）、异步调度本地 agy / codex Agent，"
        "并支持轻量级跨对话任务交接。"
    ),
    instructions=(
        "这是一个运行在 WSL Ubuntu 中的受控本地助手。"
        "执行命令前请先确认工作目录位于 allowed_dirs 内；"
        "查看环境用 get_system_status，查找/读取文件用 list_directory / search_files / search_content / read_file；"
        "局部修改代码优先用 edit_file（可传 read_file 返回的 sha256 防覆盖），整文件写入用 write_file；"
        "run_command 超过 sync_wait_sec 未结束时会自动转后台并返回 job_id，后续用 observe_job 增量读取或 stop_job 终止；"
        "如需委派本地 agy 或 codex 执行复杂任务或续聊，请先调用 get_agent_info（或 get_agent_usage 查看 agy 配额、list_agy_conversations 查本地历史对话），"
        "再用 start_agent_task 启动并配合 get_agent_task(wait_sec=20) 观察；"
        "run_command 与 start_agent_task 均支持 notify_to（多 Gemini 账号白名单别名）、notify_tag（邮件主题分流标签，不与 Agent 本地续聊 session_id 冲突）、note（接力备注）与 resource_lock（跨 Job/Agent 互斥锁）；"
        "start_agent_task 另支持 stage_notify=True 自动向 agy/codex 附加中途阶段汇报指令（需 mode='auto' 且 sandbox=False）；"
        "如需测试邮箱唤醒或主动发送阶段提醒，请直接调用 send_gmail_notify 工具（无需新建临时脚本或空转等待）；"
        "跨对话续接进度可使用 save_handoff / load_handoff。"
    ),
)


@mcp.custom_route("/", methods=["GET"])
async def _route_index(_request: Request) -> Response:
    return HTMLResponse(_INDEX_HTML, headers=_CACHE_HEADERS)


@mcp.custom_route("/favicon.ico", methods=["GET"])
async def _route_favicon_ico(_request: Request) -> Response:
    item = _STATIC_ASSETS.get("favicon.ico")
    if not item:
        return Response(status_code=404)
    return Response(item[0], media_type=item[1], headers=_CACHE_HEADERS)


@mcp.custom_route("/favicon.png", methods=["GET"])
@mcp.custom_route("/apple-touch-icon.png", methods=["GET"])
async def _route_favicon_png(_request: Request) -> Response:
    item = _STATIC_ASSETS.get("favicon.png")
    if not item:
        return Response(status_code=404)
    return Response(item[0], media_type=item[1], headers=_CACHE_HEADERS)


@mcp.custom_route("/favicon.svg", methods=["GET"])
async def _route_favicon_svg(_request: Request) -> Response:
    item = _STATIC_ASSETS.get("favicon.svg")
    if not item:
        return Response(status_code=404)
    return Response(item[0], media_type=item[1], headers=_CACHE_HEADERS)


# ---------------------------------------------------------------------------
# 系统状态
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_RO_ANNOTATIONS)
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
    return security.truncate("\n".join(sections))


# ---------------------------------------------------------------------------
# 白名单目录与文件操作
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_RO_ANNOTATIONS)
def list_allowed_roots() -> str:
    """列出当前允许访问的 WSL Ubuntu 白名单目录及权限配置。"""
    return files.list_allowed_roots()


@mcp.tool(annotations=_RO_ANNOTATIONS)
def list_directory(path: str = "", max_depth: int = 2, max_entries: int = 100) -> str:
    """列出白名单目录中的文件和子目录。path 留空时列出所有白名单根目录。"""
    return files.list_directory(path=path, max_depth=max_depth, max_entries=max_entries)


@mcp.tool(annotations=_RO_ANNOTATIONS)
def search_files(query: str, root: str = "", max_results: int = 50) -> str:
    """按文件名关键词或通配符（如 *.py、docker*，仅匹配文件名不含目录名）在白名单目录内搜索文件。"""
    return files.search_files(query=query, root=root, max_results=max_results)


@mcp.tool(annotations=_RO_ANNOTATIONS)
def search_content(keyword: str, root: str = "", max_results: int = 25) -> str:
    """在白名单目录的文本与代码文件中全文搜索关键词（自动跳过敏感文件）。"""
    return files.search_content(keyword=keyword, root=root, max_results=max_results)


@mcp.tool(annotations=_RO_ANNOTATIONS)
def read_file(path: str, start_line: int = 1, max_lines: int = 200) -> str:
    """读取白名单内的文本/代码/配置文件，支持按行号分页，并返回可用于 edit_file 校验的 sha256 指纹。"""
    return files.read_file(path=path, start_line=start_line, max_lines=max_lines)


@mcp.tool(annotations=_WRITE_ANNOTATIONS)
def write_file(path: str, content: str, mode: str = "overwrite") -> str:
    """向白名单内的文件写入内容（mode 支持 overwrite 或 append）。受 config.json 中 allow_write_files 控制。"""
    return files.write_file(path=path, content=content, mode=mode)


@mcp.tool(annotations=_WRITE_ANNOTATIONS)
def edit_file(path: str, old_text: str, new_text: str, expected_sha256: str = "") -> str:
    """精确局部替换白名单内的文本文件：要求 old_text 在文件中唯一命中，可选传入 expected_sha256 防止并发覆盖，成功后返回 unified diff。"""
    return files.edit_file(path=path, old_text=old_text, new_text=new_text, expected_sha256=expected_sha256)


# ---------------------------------------------------------------------------
# 受控命令与原生异步长任务 Job
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_EXEC_ANNOTATIONS)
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
    """在 WSL Ubuntu 白名单工作目录中执行受控命令。

    短命令在 sync_wait_sec（默认 15s，上限 25s）内结束时直接返回结果；
    超出同步等待时间仍未结束时不会中止进程，而是自动转为后台 Job（最长存活 max_runtime_sec 秒）并返回 job_id 与偏移量，
    供后续调用 observe_job 增量读取输出或 stop_job 终止；支持多账号/多对话 Gmail 提醒参数：
    notify_to（收件别名/白名单邮箱）、notify_tag（邮件主题标签）、note（接力备注）、resource_lock（跨 Job/Agent 互斥锁）。
    """
    return jobs.run_command(
        command=command,
        cwd=cwd,
        sync_wait_sec=sync_wait_sec,
        max_runtime_sec=max_runtime_sec,
        timeout_sec=timeout_sec,
        notify_gmail=notify_gmail,
        notify_to=notify_to,
        notify_tag=notify_tag,
        note=note,
        resource_lock=resource_lock,
    )


@mcp.tool(annotations=_RO_ANNOTATIONS)
def observe_job(
    job_id: str,
    wait_sec: int = 20,
    stdout_offset: int = 0,
    stderr_offset: int = 0,
    max_bytes: int = 16000,
) -> str:
    """有界等待（0-25 秒）并按字节偏移量增量读取后台 Job 的最新状态与输出日志。"""
    return jobs.observe_job(
        job_id=job_id,
        wait_sec=wait_sec,
        stdout_offset=stdout_offset,
        stderr_offset=stderr_offset,
        max_bytes=max_bytes,
    )


@mcp.tool(annotations=_RO_ANNOTATIONS)
def list_jobs(limit: int = 20, status: str = "all", notify_tag: str = "", notify_to: str = "") -> str:
    """列出最近的普通命令 Job（按时间倒序）。status 可选 all / running / done / failed / stopped / timed_out，支持按 notify_tag / notify_to 筛选。"""
    return jobs.list_jobs(limit=limit, status=status, notify_tag=notify_tag, notify_to=notify_to)


@mcp.tool(annotations=_EXEC_ANNOTATIONS)
def stop_job(job_id: str) -> str:
    """按进程组终止正在运行的普通命令后台 Job 及其子进程树。"""
    return jobs.stop_job(job_id=job_id)


# ---------------------------------------------------------------------------
# 本地 Agent (agy / codex) 后台任务管理
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_RO_ANNOTATIONS)
def get_agent_info() -> str:
    """查看本机可用的 CLI Agent（agy / codex）、可用模型、默认配置以及白名单工作目录。"""
    return agents.get_agent_info()


@mcp.tool(annotations=_RO_ANNOTATIONS)
def get_agent_usage() -> str:
    """查看本机 agy 账号配额余量（每周 / 5 小时剩余百分比与重置时间，无需启动对话）。"""
    return agents.get_agent_usage()


@mcp.tool(annotations=_RO_ANNOTATIONS)
def list_agy_conversations(limit: int = 20, sort: str = "recent") -> str:
    """列出本机 agy 已保存的历史对话（sort 支持 recent / oldest / size），可直接传 session_id 给 start_agent_task 续聊。"""
    return agents.list_agy_conversations(limit=limit, sort=sort)


@mcp.tool(annotations=_EXEC_ANNOTATIONS)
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
    """在后台异步启动本地 agy 或 codex Agent 执行任务，并立即返回 task_id。

    对于 agy，会自动启用 stream-json 实时进度输出及软超时 --print-timeout（预留收尾缓冲保留部分输出），
    并在返回中附带当前配额概况与低配额预警；可选传入：
    - sandbox=True 启用终端沙箱
    - disable_slash_commands=True 防止 prompt 中斜杠文本被误展开
    - json_schema 强制最终结果符合指定 JSON Schema（内联 JSON 对象字符串或白名单内 schema 文件路径）
    - notify_to / notify_tag / note / resource_lock / notify_gmail 用于多 Gemini 账号 Gmail 唤醒与防撞锁（不与本地续聊 session_id 冲突）
    - stage_notify=True 自动向 prompt 末尾附加带准确 --to/--tag 的 notify.py 中途阶段汇报指令（建议 mode='auto' 且 sandbox=False）
    """
    return agents.start_agent_task(
        agent=agent,
        prompt=prompt,
        cwd=cwd,
        session_id=session_id,
        model=model,
        effort=effort,
        mode=mode,
        add_dirs=add_dirs,
        max_runtime_sec=max_runtime_sec,
        sandbox=sandbox,
        disable_slash_commands=disable_slash_commands,
        json_schema=json_schema,
        notify_gmail=notify_gmail,
        notify_to=notify_to,
        notify_tag=notify_tag,
        note=note,
        resource_lock=resource_lock,
        stage_notify=stage_notify,
    )


@mcp.tool(annotations=_RO_ANNOTATIONS)
def get_agent_task(task_id: str, tail_lines: int = 80, wait_sec: int = 0) -> str:
    """查询后台 Agent 任务的最新状态、可续聊 session_id、最终答复及日志输出。支持设置 wait_sec（0-25 秒）有界等待以减少空轮询。"""
    return agents.get_agent_task(task_id=task_id, tail_lines=tail_lines, wait_sec=wait_sec)


@mcp.tool(annotations=_RO_ANNOTATIONS)
def list_agent_tasks(limit: int = 20, status: str = "all", notify_tag: str = "", notify_to: str = "") -> str:
    """列出最近的本地 Agent 后台任务及其 session_id（按时间倒序，支持按 status / notify_tag / notify_to 筛选）。"""
    return agents.list_agent_tasks(limit=limit, status=status, notify_tag=notify_tag, notify_to=notify_to)


@mcp.tool(annotations=_EXEC_ANNOTATIONS)
def stop_agent_task(task_id: str) -> str:
    """终止正在运行的本地 Agent 后台任务。"""
    return agents.stop_agent_task(task_id=task_id)


# ---------------------------------------------------------------------------
# 轻量级跨对话任务交接
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_WRITE_ANNOTATIONS)
def save_handoff(
    project: str,
    summary: str,
    decisions: str = "",
    next_steps: str = "",
    job_ids: list[str] | None = None,
    agent_task_ids: list[str] | None = None,
) -> str:
    """保存或更新指定项目的跨对话交接上下文（进度摘要、决策约束、下一步待办及关联 Job / Agent 任务 ID）。"""
    return handoff.save_handoff(
        project=project,
        summary=summary,
        decisions=decisions,
        next_steps=next_steps,
        job_ids=job_ids,
        agent_task_ids=agent_task_ids,
    )


@mcp.tool(annotations=_RO_ANNOTATIONS)
def load_handoff(project: str = "") -> str:
    """读取指定项目的交接上下文并自动刷新关联 Job / Agent 任务的实时状态；project 留空时列出全部已保存交接。"""
    return handoff.load_handoff(project=project)


# ---------------------------------------------------------------------------
# 主动 Gmail 提醒（免临时脚本 / 免空转等待）
# ---------------------------------------------------------------------------

@mcp.tool(annotations=_WRITE_ANNOTATIONS)
def send_gmail_notify(
    subject: str,
    body: str = "",
    notify_to: str = "",
    notify_tag: str = "",
    stage: str = "",
    status: str = "progress",
    note: str = "",
    dry_run: bool = False,
) -> str:
    """复用 config.json 白名单与代理直接发送 Gmail 提醒邮件（用于连通性测试或阶段进度唤醒，无需写临时脚本或跑空转任务）。

    主题自动拼接为 [WslDesk-Done][<notify_tag>] [<stage>] <subject>，可直接匹配现有 Gmail 唤醒规则；
    dry_run=True 时仅校验白名单并返回邮件预览，不实际连接 SMTP。
    """
    ok, detail, full_subject, full_body = notify.send_custom_gmail(
        subject=subject,
        body=body,
        notify_to=notify_to,
        notify_tag=notify_tag,
        stage=stage,
        status=status,
        note=note,
        cwd="",
        source_id="mcp:send_gmail_notify",
        dry_run=bool(dry_run),
    )
    if dry_run:
        return f"{detail}\nSubject: {full_subject}\n--- Body Preview ---\n{full_body.rstrip()}"
    if not ok:
        raise RuntimeError(detail)
    return f"{detail}\nSubject: {full_subject}"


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

    cfg = security.load_config(Path(args.config))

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

    ncfg = cfg.get("gmail_notify") or {}
    aliases, _ = notify.get_allowed_recipients()
    alias_str = ", ".join(sorted(aliases.keys())) if aliases else "(默认收件人)"
    fail_note = ", 失败立即发" if ncfg.get("notify_on_failure", True) else ""
    proxy_label = notify.redact_proxy_label(notify.resolve_smtp_proxy(ncfg.get("proxy", "auto")))
    gmail_status = (
        f"开启 (Job>={int(ncfg.get('min_job_duration_sec', 30))}s / Agent>={int(ncfg.get('min_agent_duration_sec', 0))}s{fail_note} | 代理: {proxy_label} | 别名: {alias_str})"
        if ncfg.get("enabled")
        else "关闭"
    )
    print("=" * 68)
    print("  WSL Ubuntu 本地控制 MCP 服务端已启动 (Streamable HTTP / Stateless)")
    print("=" * 68)
    print(f"  本地地址:   http://{host}:{port}{mcp_path}")
    print(f"  允许 Host:  {', '.join(allowed_hosts) if allowed_hosts else '(未限制)'}")
    print(f"  白名单目录: {', '.join(str(r) for r in security.ALLOWED_ROOTS)}")
    print(f"  命令模式:   {cfg.get('command_mode')} | 允许写文件: {cfg.get('allow_write_files')}")
    print(
        f"  Job 配置:   同步等待={cfg.get('default_sync_wait_sec')}s | "
        f"最长运行={cfg.get('max_job_runtime_sec')}s | 最大并发={cfg.get('max_concurrent_jobs')}"
    )
    print(
        f"  Agent 配置: 最长运行={cfg.get('max_agent_runtime_sec')}s | "
        f"最大并发={cfg.get('max_concurrent_agents')}"
    )
    print(f"  Gmail 提醒: {gmail_status}")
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
