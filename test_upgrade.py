"""WslDesk 升级回归与功能自检脚本（执行完毕后自动清理测试产生的临时记录）。"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

import files
import handoff
import jobs
import security
import server


def main() -> None:
    security.load_config(BASE / "config.json")
    assert ".jobs" in security.EXCLUDED_DIRS_LOWER
    assert ".sessions" in security.EXCLUDED_DIRS_LOWER
    print("[PASS] 1. 配置加载与内部目录屏蔽")

    tool_names = set(server.mcp._tool_manager._tools.keys())
    expected_tools = {
        "get_system_status",
        "list_allowed_roots",
        "list_directory",
        "search_files",
        "search_content",
        "read_file",
        "write_file",
        "edit_file",
        "run_command",
        "observe_job",
        "list_jobs",
        "stop_job",
        "get_agent_info",
        "start_agent_task",
        "get_agent_task",
        "list_agent_tasks",
        "stop_agent_task",
        "save_handoff",
        "load_handoff",
    }
    missing = expected_tools - tool_names
    assert not missing, f"缺少工具: {missing}"
    print(f"[PASS] 2. MCP 工具注册完整（共 {len(tool_names)} 个）")

    for bad_cmd in ("echo hi; ls", "ls && pwd", "sudo ls", "rm -rf /tmp/x"):
        try:
            security.validate_command(bad_cmd)
            raise AssertionError(f"应当拦截高危命令: {bad_cmd}")
        except PermissionError:
            pass
    print("[PASS] 3. 命令白名单与 Shell 元字符拦截正常")

    tmp_file = BASE / "_tmp_test_edit.txt"
    tmp_script = BASE / "_tmp_long_job.py"
    created_jobs: list[str] = []
    handoff_slug = "_tmp_selfcheck_proj"
    try:
        files.write_file(str(tmp_file), "alpha\nbeta\ngamma\nbeta\n", mode="overwrite")
        read_out = files.read_file(str(tmp_file))
        m_sha = re.search(r"sha256: ([0-9a-f]{12})", read_out)
        assert m_sha, f"read_file 未返回 sha256: {read_out}"
        sha1 = m_sha.group(1)

        try:
            files.edit_file(str(tmp_file), "beta", "BETA", expected_sha256=sha1)
            raise AssertionError("重复匹配应当拒绝")
        except ValueError as exc:
            assert "命中 2 次" in str(exc)

        try:
            files.edit_file(str(tmp_file), "alpha", "ALPHA", expected_sha256="000000000000")
            raise AssertionError("sha256 不匹配应当拒绝")
        except ValueError as exc:
            assert "指纹不匹配" in str(exc)

        edit_out = files.edit_file(str(tmp_file), "alpha\nbeta", "ALPHA\nBETA", expected_sha256=sha1)
        assert "[DIFF]" in edit_out and "-alpha" in edit_out and "+ALPHA" in edit_out
        print("[PASS] 4. read_file 指纹与 edit_file 精确替换/冲突保护/diff 正常")

        short_out = jobs.run_command("python3 -c 'print(12345)'", cwd=str(BASE), sync_wait_sec=5)
        assert "退出码: 0" in short_out and "12345" in short_out
        m_short = re.search(r"job_id: (\S+)", short_out)
        if m_short:
            created_jobs.append(m_short.group(1))
        print("[PASS] 5. 短命令同步直出正常")

        tmp_script.write_text(
            "import sys, time\n"
            "mode = sys.argv[1]\n"
            "if mode == 'two_step':\n"
            "    print('PART_ONE', flush=True)\n"
            "    time.sleep(2.2)\n"
            "    print('PART_TWO', flush=True)\n"
            "else:\n"
            "    time.sleep(30)\n",
            encoding="utf-8",
        )

        long_out = jobs.run_command(
            f"python3 -u {tmp_script.name} two_step",
            cwd=str(BASE),
            sync_wait_sec=1,
            max_runtime_sec=30,
        )
        assert "已转入后台运行" in long_out
        m_jid = re.search(r"- job_id: (\S+)", long_out)
        m_off = re.search(r"next_stdout_offset: (\d+)", long_out)
        assert m_jid and m_off, f"未解析到 job_id/offset: {long_out}"
        jid1 = m_jid.group(1)
        off1 = int(m_off.group(1))
        created_jobs.append(jid1)

        obs_out = jobs.observe_job(jid1, wait_sec=5, stdout_offset=off1)
        assert "status: done" in obs_out and "PART_TWO" in obs_out
        assert "PART_ONE" not in obs_out, "增量读取不应重复返回 PART_ONE"
        print("[PASS] 6. 长命令自动转后台与 observe_job 有界等待/增量游标正常")

        sleep_out = jobs.run_command(
            f"python3 -u {tmp_script.name} sleep",
            cwd=str(BASE),
            sync_wait_sec=1,
            max_runtime_sec=60,
        )
        m_jid2 = re.search(r"- job_id: (\S+)", sleep_out)
        assert m_jid2
        jid2 = m_jid2.group(1)
        created_jobs.append(jid2)
        stop_out = jobs.stop_job(jid2)
        assert "已终止" in stop_out
        obs_stopped = jobs.observe_job(jid2, wait_sec=0)
        assert "status: stopped" in obs_stopped
        print("[PASS] 7. stop_job 进程组终止正常")

        list_out = jobs.list_jobs(limit=10, status="stopped")
        assert jid2 in list_out
        print("[PASS] 8. list_jobs 列表与状态筛选正常")

        save_out = handoff.save_handoff(
            project=handoff_slug,
            summary="完成 WslDesk 异步 Job 升级测试",
            decisions="使用 .sessions/ 存 JSON",
            next_steps="重启 wsl-mcp.service",
            job_ids=[jid1, jid2],
        )
        assert ".sessions" in save_out
        load_out = handoff.load_handoff(handoff_slug)
        assert jid1 in load_out and "done" in load_out and jid2 in load_out and "stopped" in load_out
        list_ho = handoff.load_handoff("")
        assert handoff_slug in list_ho
        print("[PASS] 9. save_handoff / load_handoff 及关联 Job 状态刷新正常")

    finally:
        for p in (tmp_file, tmp_script):
            if p.exists():
                p.unlink()
        for jid in created_jobs:
            jdir = jobs.JOBS_DIR / jid
            if jdir.exists():
                shutil.rmtree(jdir, ignore_errors=True)
        ho_file = handoff.SESSIONS_DIR / f"{handoff_slug}.json"
        if ho_file.exists():
            ho_file.unlink()

    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    main()
