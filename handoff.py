"""轻量级跨对话任务交接（保存在 WLSDesk/.sessions/<project>.json）。"""

from __future__ import annotations

import datetime
import json
import re
from pathlib import Path
from typing import Any

import agents
import jobs
import security

SESSIONS_DIR = security.BASE_DIR / ".sessions"


def _slugify_project(project: str) -> str:
    raw = (project or "").strip()
    if not raw:
        raise ValueError("project 不能为空。")
    if "/" in raw or "\\" in raw or ".." in raw:
        raise ValueError("project 名称不能包含路径分隔符或 '..'。")
    slug = re.sub(r"[^a-zA-Z0-9._\-\u4e00-\u9fff]+", "_", raw).strip("._")
    if not slug:
        raise ValueError("无效的 project 名称。")
    return slug[:80]


def save_handoff(
    project: str,
    summary: str,
    decisions: str = "",
    next_steps: str = "",
    job_ids: list[str] | None = None,
    agent_task_ids: list[str] | None = None,
) -> str:
    """保存或更新指定项目的跨对话交接上下文（存放在 WLSDesk/.sessions/<project>.json）。"""
    slug = _slugify_project(project)
    if not summary or not summary.strip():
        raise ValueError("summary 不能为空。")

    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    path = SESSIONS_DIR / f"{slug}.json"
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    created_at = now
    if path.is_file():
        try:
            old = json.loads(path.read_text(encoding="utf-8"))
            created_at = str(old.get("created_at") or now)
        except (OSError, json.JSONDecodeError):
            pass

    clean_jobs = [security.validate_safe_id(j, "job_id") for j in (job_ids or []) if str(j).strip()]
    clean_tasks = [security.validate_safe_id(t, "task_id") for t in (agent_task_ids or []) if str(t).strip()]

    data: dict[str, Any] = {
        "project": project.strip(),
        "slug": slug,
        "summary": summary.strip(),
        "decisions": (decisions or "").strip(),
        "next_steps": (next_steps or "").strip(),
        "job_ids": clean_jobs,
        "agent_task_ids": clean_tasks,
        "created_at": created_at,
        "updated_at": now,
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return (
        f"已保存项目交接上下文: {project.strip()}\n"
        f"- 文件: {path}\n"
        f"- 更新时间: {now}\n"
        f"- 关联 Job: {len(clean_jobs)} 个 | 关联 Agent 任务: {len(clean_tasks)} 个"
    )


def load_handoff(project: str = "") -> str:
    """读取指定项目的交接上下文及关联任务的最新状态；project 留空时列出所有已保存的项目交接。"""
    if not SESSIONS_DIR.exists():
        return "暂无已保存的项目交接记录。"

    if not project or not project.strip():
        files = sorted(SESSIONS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not files:
            return "暂无已保存的项目交接记录。"
        lines = [f"共 {len(files)} 条项目交接记录："]
        for fp in files[:30]:
            try:
                data = json.loads(fp.read_text(encoding="utf-8"))
                preview = str(data.get("summary", "")).replace("\n", " ")[:100]
                lines.append(f"- {data.get('project', fp.stem)} (更新: {data.get('updated_at', '-')}) | {preview}")
            except Exception as exc:
                lines.append(f"- {fp.stem}: 读取失败 ({exc})")
        return security.truncate("\n".join(lines))

    slug = _slugify_project(project)
    path = SESSIONS_DIR / f"{slug}.json"
    if not path.is_file():
        raise FileNotFoundError(f"未找到项目 '{project}' 的交接记录。")

    data = json.loads(path.read_text(encoding="utf-8"))
    lines = [
        f"=== 项目交接: {data.get('project', slug)} ===",
        f"创建时间: {data.get('created_at', '-')} | 更新时间: {data.get('updated_at', '-')}",
        f"\n[当前进度摘要]\n{data.get('summary', '')}",
    ]
    if data.get("decisions"):
        lines.append(f"\n[已确认决策与约束]\n{data['decisions']}")
    if data.get("next_steps"):
        lines.append(f"\n[下一步待办]\n{data['next_steps']}")

    job_ids = data.get("job_ids") or []
    if job_ids:
        lines.append("\n[关联普通命令 Job 实时状态]")
        for jid in job_ids:
            lines.append(f"- {jobs.get_job_summary(jid)}")

    task_ids = data.get("agent_task_ids") or []
    if task_ids:
        lines.append("\n[关联 Agent 任务实时状态]")
        for tid in task_ids:
            lines.append(f"- {agents.get_agent_task_summary(tid)}")

    return security.truncate("\n".join(lines))
