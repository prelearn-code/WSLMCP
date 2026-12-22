"""WslDesk 升级回归与功能自检脚本（执行完毕后自动清理测试产生的临时记录，且测试期间静默外部通知）。"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

import agents
import files
import handoff
import jobs
import notify
import security
import server


def main() -> None:
    security.load_config(BASE / "config.json")
    # 测试期间拦截真实 Gmail 发送，同时记录触发次数与内容以验证路由/过滤逻辑
    captured_notifications: list[dict[str, object]] = []
    orig_dispatch = notify._dispatch_gmail_async

    def _fake_dispatch(
        subject: str,
        body: str,
        recipient: str,
        recipient_alias: str,
        *,
        meta_note: str = "",
        on_done=None,
    ) -> None:
        captured_notifications.append(
            {
                "subject": subject,
                "body": body,
                "recipient": recipient,
                "recipient_alias": recipient_alias,
                "meta_note": meta_note,
            }
        )
        if on_done is not None:
            on_done(True, f"mocked send to {recipient}")

    notify._dispatch_gmail_async = _fake_dispatch  # type: ignore[assignment]

    assert ".jobs" in security.EXCLUDED_DIRS_LOWER
    assert ".sessions" in security.EXCLUDED_DIRS_LOWER
    assert "build" in security.EXCLUDED_DIRS_LOWER
    assert ".dsh-build" in security.EXCLUDED_DIRS_LOWER
    print("[PASS] 1. 配置加载、内部目录与大型构建目录屏蔽")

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
        "get_agent_usage",
        "list_agy_conversations",
        "start_agent_task",
        "get_agent_task",
        "list_agent_tasks",
        "stop_agent_task",
        "save_handoff",
        "load_handoff",
        "send_gmail_notify",
    }
    missing = expected_tools - tool_names
    assert not missing, f"缺少工具: {missing}"
    ro_tools = {
        "get_system_status",
        "list_allowed_roots",
        "list_directory",
        "search_files",
        "search_content",
        "read_file",
        "observe_job",
        "list_jobs",
        "get_agent_info",
        "get_agent_usage",
        "list_agy_conversations",
        "get_agent_task",
        "list_agent_tasks",
        "load_handoff",
    }
    write_tools = {"write_file", "edit_file", "save_handoff", "send_gmail_notify"}
    exec_tools = {"run_command", "stop_job", "start_agent_task", "stop_agent_task"}
    for tname, tdef in server.mcp._tool_manager._tools.items():
        ann = getattr(tdef, "annotations", None)
        assert ann is not None, f"工具 {tname} 缺少 ToolAnnotations"
        if tname in ro_tools:
            assert ann.read_only_hint is True and ann.destructive_hint is False, f"{tname} 注解错误: {ann}"
        elif tname in write_tools:
            assert ann.read_only_hint is False and ann.destructive_hint is False, f"{tname} 注解错误: {ann}"
        elif tname in exec_tools:
            assert ann.read_only_hint is False and ann.destructive_hint is True, f"{tname} 注解错误: {ann}"
    print(f"[PASS] 2. MCP 工具注册与 ToolAnnotations 完整（共 {len(tool_names)} 个）")

    for bad_cmd in ("echo hi; ls", "ls && pwd", "sudo ls", "rm -rf /tmp/x"):
        try:
            security.validate_command(bad_cmd)
            raise AssertionError(f"应当拦截高危命令: {bad_cmd}")
        except PermissionError:
            pass
    # P0 安全回归：硬拦截 WLSDesk/config.json（防止通过 MCP 读出 secret_path / Bot Token）
    try:
        files.read_file(str(BASE / "config.json"))
        raise AssertionError("read_file 应当拦截 WLSDesk/config.json")
    except PermissionError:
        pass
    try:
        security.validate_command("cat config.json", work_dir=BASE)
        raise AssertionError("validate_command 应当拦截相对路径 config.json")
    except PermissionError:
        pass
    try:
        security.validate_command(f"cat {BASE / 'config.json'}")
        raise AssertionError("validate_command 应当拦截绝对路径 WLSDesk/config.json")
    except PermissionError:
        pass
    sf_cfg = files.search_files("config.json", root=str(BASE), max_results=20)
    assert f"{BASE / 'config.json'}" not in sf_cfg, f"search_files 不应暴露 config.json: {sf_cfg}"
    sc_cfg = files.search_content("app_password", root=str(BASE), max_results=20)
    assert f"{BASE / 'config.json'}" not in sc_cfg, f"search_content 不应命中 config.json: {sc_cfg}"
    # 校验 Gmail 白名单路由、代理规范化与凭据脱敏
    assert notify.resolve_gmail_recipient("") == ("uestcprelearn1@gmail.com", "uestcprelearn1")
    assert notify.resolve_gmail_recipient("zzuprelearn") == ("zzuprelearn@gmail.com", "zzuprelearn")
    assert notify.resolve_gmail_recipient("abandon.zw@gmail.com") == ("abandon.zw@gmail.com", "abandon")
    assert notify.resolve_gmail_recipient("uestcprelearn") == ("uestcprelearn@gmail.com", "uestcprelearn")
    try:
        notify.resolve_gmail_recipient("hacker@evil.com")
        raise AssertionError("未登记邮箱应当被拒绝")
    except PermissionError:
        pass
    assert notify.resolve_smtp_proxy("") == ""
    assert notify.resolve_smtp_proxy("direct") == ""
    assert notify.resolve_smtp_proxy("http://127.0.0.1:7897") == "http://127.0.0.1:7897"
    assert notify.redact_proxy_label("http://user:secret@127.0.0.1:7897") == "http://127.0.0.1:7897"
    roots_view = files.list_allowed_roots()
    assert "zzuprelearn" in roots_view and "abandon" in roots_view and "Mtvr" not in roots_view
    print("[PASS] 3. 命令白名单、config.json 硬拦截、Gmail 白名单路由与代理脱敏正常")

    # 4. rg 搜索加速与排除目录验证
    t0 = time.monotonic()
    sf_out = files.search_files("server.py", root=str(BASE), max_results=10)
    sc_out = files.search_content("MCPServer", root=str(BASE), max_results=10)
    elapsed_search = time.monotonic() - t0
    assert "server.py" in sf_out and "server.py" in sc_out
    assert elapsed_search < 3.0, f"搜索过慢: {elapsed_search:.2f}s"
    print(f"[PASS] 4. rg 加速搜索正常（耗时 {elapsed_search:.3f}s）")

    # 5. codex 路径探测（跳过 /mnt/）与 progress_tail / agy 超长 prompt 保护
    codex_bin = agents._find_agent_binary("codex")
    assert not codex_bin.startswith("/mnt/"), f"不应优先命中 Windows codex: {codex_bin}"
    long_prompt = "A" * (agents.AGY_INLINE_PROMPT_LIMIT_BYTES + 1000)
    dummy_prompt_file = BASE / "_tmp_long_prompt.txt"
    argv_long, use_stdin_long = agents._build_agent_command(
        agent="agy",
        bin_path="/usr/local/bin/agy",
        prompt=long_prompt,
        prompt_path=dummy_prompt_file,
        work_dir=BASE,
        extra_dirs=[],
        session_id="",
        model="",
        effort="",
        mode="readonly",
        last_msg_path=BASE / "_tmp_last.txt",
        soft_timeout_sec=120,
        sandbox=True,
        disable_slash_commands=True,
    )
    assert not use_stdin_long
    assert "--output-format" in argv_long and "stream-json" in argv_long
    assert "--print-timeout" in argv_long and "120s" in argv_long
    assert "--sandbox" in argv_long and "--disable-slash-commands" in argv_long
    assert len(argv_long[-1].encode("utf-8")) < 1000 and str(dummy_prompt_file) in argv_long[-1]
    print(f"[PASS] 5. codex 原生路径探测 ({codex_bin}) 与 agy 1.6.1 命令参数/超长 prompt 保护正常")

    tmp_file = BASE / "_tmp_test_edit.txt"
    tmp_script = BASE / "_tmp_long_job.py"
    created_jobs: list[str] = []
    created_tasks: list[str] = []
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
        print("[PASS] 6. read_file 指纹与 edit_file 精确替换/冲突保护/diff 正常")

        # 7. 短命令同步直出（不应触发通知）
        before_n = len(captured_notifications)
        short_out = jobs.run_command("python3 -c 'print(12345)'", cwd=str(BASE), sync_wait_sec=5)
        assert "退出码: 0" in short_out and "12345" in short_out
        m_short = re.search(r"job_id: (\S+)", short_out)
        assert m_short
        short_jid = m_short.group(1)
        created_jobs.append(short_jid)
        assert len(captured_notifications) == before_n, "短同步命令不应触发外部推送"

        # 7b. 死锁回归测试：对已结束的 Job 调用 stop_job 不应死锁
        stop_done_out = jobs.stop_job(short_jid)
        assert "当前未在运行" in stop_done_out
        print("[PASS] 7. 短命令同步直出、免刷屏过滤及 stop_job(已结束) 无死锁验证正常")

        tmp_script.write_text(
            "import os, sys, time\n"
            "mode = sys.argv[1]\n"
            "if mode == 'two_step':\n"
            "    print('PART_ONE', flush=True)\n"
            "    time.sleep(2.0)\n"
            "    print('PART_TWO', flush=True)\n"
            "elif mode == 'show_env':\n"
            "    for k in ('WSLDESK_NOTIFY_CLI', 'WSLDESK_NOTIFY_TO', 'WSLDESK_NOTIFY_TAG', 'WSLDESK_JOB_ID'):\n"
            "        print(f'{k}={os.getenv(k, \"\")}', flush=True)\n"
            "else:\n"
            "    time.sleep(30)\n",
            encoding="utf-8",
        )

        # 8. 转入后台的长命令：验证 Watcher 自动写 finished_at/duration_sec、observe_job 增量读取、自动触发通知
        before_n = len(captured_notifications)
        long_out = jobs.run_command(
            f"python3 -u {tmp_script.name} two_step",
            cwd=str(BASE),
            sync_wait_sec=1,
            max_runtime_sec=30,
            notify_to="zzuprelearn",
            notify_tag="wsl_test_job",
            note="check PART_TWO output",
        )
        assert "已转入后台运行" in long_out and "notify_tag: wsl_test_job" in long_out
        m_jid = re.search(r"- job_id: (\S+)", long_out)
        m_off = re.search(r"next_stdout_offset: (\d+)", long_out)
        assert m_jid and m_off, f"未解析到 job_id/offset: {long_out}"
        jid1 = m_jid.group(1)
        off1 = int(m_off.group(1))
        created_jobs.append(jid1)

        # 不调用 observe_job，直接等 Watcher 自动完成并落盘 meta.json
        deadline = time.monotonic() + 5.0
        meta1: dict[str, object] = {}
        while time.monotonic() < deadline:
            meta1 = json.loads((jobs.JOBS_DIR / jid1 / "meta.json").read_text(encoding="utf-8"))
            if meta1.get("status") != "running":
                break
            time.sleep(0.1)
        assert meta1.get("status") == "done", f"Watcher 未自动更新状态: {meta1}"
        assert meta1.get("finished_at") and meta1.get("duration_sec") is not None
        if security.RUNTIME_CONFIG.get("gmail_notify", {}).get("enabled"):
            assert len(captured_notifications) == before_n + 1, f"后台 Job 完成应触发一次 Gmail 通知: {captured_notifications}"
            last_n = captured_notifications[-1]
            assert last_n["recipient"] == "zzuprelearn@gmail.com"
            assert "[wsl_test_job]" in str(last_n["subject"])
            assert "check PART_TWO output" in str(last_n["body"])

        obs_out = jobs.observe_job(jid1, wait_sec=0, stdout_offset=off1)
        assert "status: done" in obs_out and "PART_TWO" in obs_out
        assert "PART_ONE" not in obs_out, "增量读取不应重复返回 PART_ONE"
        assert "notify_tag: wsl_test_job" in obs_out and "Gmail 提醒: 已发送" in obs_out
        print("[PASS] 8. 长命令自动转后台、Watcher 精准记时、Gmail 路由/备注通知与增量游标正常")

        # 9. stop_job 进程组终止 + 跨 Job/Agent resource_lock 互斥 + 重复停止无死锁
        sleep_out = jobs.run_command(
            f"python3 -u {tmp_script.name} sleep",
            cwd=str(BASE),
            sync_wait_sec=1,
            max_runtime_sec=60,
            resource_lock="gpu:0",
            notify_tag="lock_owner",
        )
        m_jid2 = re.search(r"- job_id: (\S+)", sleep_out)
        assert m_jid2
        jid2 = m_jid2.group(1)
        created_jobs.append(jid2)
        try:
            agents.start_agent_task("codex", "noop", cwd=str(BASE), resource_lock="gpu:0", notify_tag="lock_waiter")
            raise AssertionError("相同 resource_lock 应当阻止 Agent 并发启动")
        except RuntimeError as exc:
            assert "gpu:0" in str(exc) and jid2 in str(exc)
        stop_out = jobs.stop_job(jid2)
        assert "已终止" in stop_out
        obs_stopped = jobs.observe_job(jid2, wait_sec=0)
        assert "status: stopped" in obs_stopped
        stop_again = jobs.stop_job(jid2)
        assert "当前未在运行" in stop_again
        # 锁应已在 stop_job 后自动释放
        security.acquire_resource_lock("gpu:0", owner_kind="test", owner_id="verify-unlock")
        security.release_resource_lock("gpu:0", "verify-unlock")
        print("[PASS] 9. stop_job 进程组终止、跨 Job/Agent resource_lock 互斥与释放正常")

        # 10. Agent 任务解析 progress_tail + stop_agent_task(已结束 & 重启后孤儿进程组回退) 无死锁验证
        fake_tid = "_tmp_agent_test_01"
        created_tasks.append(fake_tid)
        fake_dir = agents.AGENT_TASKS_DIR / fake_tid
        fake_dir.mkdir(parents=True, exist_ok=True)
        (fake_dir / "stdout.log").write_text(
            "\n".join(
                [
                    json.dumps({"type": "thread.started", "thread_id": "thr-demo-123"}),
                    json.dumps({"type": "turn.started"}),
                    json.dumps(
                        {
                            "type": "item.completed",
                            "item": {
                                "type": "command_execution",
                                "command": "pytest -q",
                                "exit_code": 0,
                            },
                        }
                    ),
                    json.dumps(
                        {
                            "type": "item.completed",
                            "item": {"type": "agent_message", "text": "所有测试已通过"},
                        }
                    ),
                ]
            ),
            encoding="utf-8",
        )
        # 模拟一个服务重启后仍在跑的独立进程组（不在 AGENT_PROCS 中）
        orphan_proc = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"], start_new_session=True)
        try:
            security.write_json_atomic(
                fake_dir / "meta.json",
                {
                    "task_id": fake_tid,
                    "agent": "codex",
                    "status": "running",
                    "pid": orphan_proc.pid,
                    "pgid": orphan_proc.pid,
                    "cwd": str(BASE),
                    "mode": "readonly",
                    "model": "(default)",
                    "prompt_preview": "demo",
                    "created_at": "2026-12-09 20:00:00",
                    "finished_at": "",
                    "duration_sec": None,
                    "returncode": None,
                },
            )
            task_view = agents.get_agent_task(fake_tid, wait_sec=0)
            assert "[最近执行进度]" in task_view and "pytest -q" in task_view and "thr-demo-123" in task_view
            stop_agent_out = agents.stop_agent_task(fake_tid)
            assert "已终止任务" in stop_agent_out
            orphan_proc.wait(timeout=3)
            # 再次停止已结束任务：验证无死锁
            stop_agent_again = agents.stop_agent_task(fake_tid)
            assert "当前未在运行" in stop_agent_again
        finally:
            if orphan_proc.poll() is None:
                orphan_proc.kill()
                orphan_proc.wait(timeout=2)

        # 10b. 验证 Agent 并发上限检查与超时收尾逻辑
        assert security.RUNTIME_CONFIG.get("max_concurrent_agents", 0) >= 1
        assert security.RUNTIME_CONFIG.get("max_agent_runtime_sec", 0) >= 60
        orig_max_agents = security.RUNTIME_CONFIG["max_concurrent_agents"]
        try:
            security.RUNTIME_CONFIG["max_concurrent_agents"] = 0
            try:
                agents.start_agent_task("codex", "noop", cwd=str(BASE))
                raise AssertionError("超出 max_concurrent_agents 应当拒绝启动")
            except RuntimeError as exc:
                assert "已达上限" in str(exc)
        finally:
            security.RUNTIME_CONFIG["max_concurrent_agents"] = orig_max_agents
        print("[PASS] 10. Agent progress_tail、重启回退无死锁及并发上限护栏验证正常")

        list_out = jobs.list_jobs(limit=10, status="stopped")
        assert jid2 in list_out
        list_tagged = jobs.list_jobs(limit=10, notify_tag="wsl_test_job", notify_to="zzuprelearn")
        assert jid1 in list_tagged and jid2 not in list_tagged
        print("[PASS] 11. list_jobs 列表、状态及 notify_tag/notify_to 筛选正常")

        save_out = handoff.save_handoff(
            project=handoff_slug,
            summary="完成 WslDesk 稳态与通知升级测试",
            decisions="使用 Watcher + Telegram 通知 + rg 搜索",
            next_steps="重启 wsl-mcp.service",
            job_ids=[jid1, jid2],
        )
        assert ".sessions" in save_out
        load_out = handoff.load_handoff(handoff_slug)
        assert jid1 in load_out and "done" in load_out and jid2 in load_out and "stopped" in load_out
        list_ho = handoff.load_handoff("")
        assert handoff_slug in list_ho
        print("[PASS] 12. save_handoff / load_handoff 及关联 Job 状态刷新正常")

        # 13. agy 1.6.1 stream-json 解析、usage/turns/local_takeover 展示、错误语义及配额查询
        agy_tid = "_tmp_agy_stream_test"
        created_tasks.append(agy_tid)
        agy_dir = agents.AGENT_TASKS_DIR / agy_tid
        agy_dir.mkdir(parents=True, exist_ok=True)
        (agy_dir / "stdout.log").write_text(
            "\n".join(
                [
                    json.dumps({"event": "init", "conversation_id": "conv-agy-161", "init": {"model": "gemini-4-hydrogen-low"}}),
                    json.dumps({"event": "step_update", "step_update": {"step_type": "user_input", "state": "DONE"}}),
                    json.dumps({"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "text_delta": "hel"}}),
                    json.dumps({"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "duration_seconds": 1.8}}),
                    json.dumps({"event": "command_result", "command": {"name": "model"}}),
                    json.dumps({"event": "tool_start", "tool": "read_file"}),
                    json.dumps({"event": "text_delta", "delta": "ignored"}),
                    json.dumps(
                        {
                            "event": "result",
                            "result": {
                                "conversation_id": "conv-agy-161",
                                "status": "SUCCESS",
                                "response": "已完成检查",
                                "num_turns": 3,
                                "usage": {
                                    "input_tokens": 1200,
                                    "output_tokens": 300,
                                    "thinking_tokens": 50,
                                    "cache_read_tokens": 400,
                                    "total_tokens": 1500,
                                },
                            },
                        }
                    ),
                ]
            ),
            encoding="utf-8",
        )
        security.write_json_atomic(
            agy_dir / "meta.json",
            {
                "task_id": agy_tid,
                "agent": "agy",
                "status": "done",
                "pid": 0,
                "pgid": 0,
                "cwd": str(BASE),
                "mode": "readonly",
                "model": "(default)",
                "prompt_preview": "stream test",
                "created_at": "2026-12-19 22:00:00",
                "finished_at": "2026-12-19 22:00:05",
                "duration_sec": 5.0,
                "returncode": 3,
            },
        )
        agy_view = agents.get_agent_task(agy_tid, wait_sec=0)
        assert "conv-agy-161" in agy_view and "已完成检查" in agy_view
        assert "turns=3" in agy_view and "in=1,200" in agy_view and "out=300" in agy_view
        assert "local_takeover: agy -r conv-agy-161" in agy_view
        assert "退出码 3" in agy_view
        assert "[init] model=gemini-4-hydrogen-low" in agy_view
        assert "[step:agent_response:DONE] 1.8s" in agy_view
        assert "[step:agent_response:ACTIVE]" not in agy_view
        assert "[tool_start] read_file" in agy_view and "text_delta" not in agy_view

        # 单行 stream-json 进行中事件 + AGY_ERROR stderr 补抓
        agy_err_tid = "_tmp_agy_err_test"
        created_tasks.append(agy_err_tid)
        agy_err_dir = agents.AGENT_TASKS_DIR / agy_err_tid
        agy_err_dir.mkdir(parents=True, exist_ok=True)
        (agy_err_dir / "stdout.log").write_text(
            json.dumps({"event": "tool_start", "tool": "run_command"}),
            encoding="utf-8",
        )
        parsed_single = agents._parse_agent_output("agy", agy_err_dir)
        assert "[tool_start] run_command" in parsed_single["progress_tail"]
        (agy_err_dir / "stdout.log").write_text("", encoding="utf-8")
        (agy_err_dir / "stderr.log").write_text('Error: conversation "missing-id" not found\n', encoding="utf-8")
        parsed_err = agents._parse_agent_output("agy", agy_err_dir)
        assert any("not found" in e for e in parsed_err["errors"])

        # 实时验证 agy --output-format json models 与 agy usage --json
        _, live_models = agents._read_agy_models()
        assert live_models and any("gemini" in m.lower() for m in live_models), f"未解析到 agy 模型: {live_models}"
        usage_out = agents.get_agent_usage()
        assert "agy 账号配额余量" in usage_out and "剩余" in usage_out
        print(f"[PASS] 13. agy 1.6.1 stream-json 解析、usage/接管提示、JSON models ({len(live_models)} 个) 与配额查询正常")

        # 14. json_schema 校验与安全限制、list_agy_conversations 倒序列表、低配额预警
        smode, spayload = agents._prepare_agy_json_schema('{"type": "object", "properties": {"ok": {"type": "boolean"}}}')
        assert smode == "inline" and '"type":"object"' in spayload
        argv_schema, _ = agents._build_agent_command(
            agent="agy",
            bin_path="/usr/local/bin/agy",
            prompt="hi",
            prompt_path=dummy_prompt_file,
            work_dir=BASE,
            extra_dirs=[],
            session_id="",
            model="",
            effort="",
            mode="readonly",
            last_msg_path=BASE / "_tmp_last.txt",
            json_schema=spayload,
        )
        assert "--json-schema" in argv_schema and spayload in argv_schema
        try:
            agents._prepare_agy_json_schema("{bad json")
            raise AssertionError("非法 JSON schema 应当拒绝")
        except ValueError:
            pass
        try:
            agents._prepare_agy_json_schema(str(BASE / "config.json"))
            raise AssertionError("json_schema 不应允许读取受保护的 config.json")
        except PermissionError:
            pass
        try:
            agents.start_agent_task("codex", "noop", cwd=str(BASE), json_schema='{"type":"object"}')
            raise AssertionError("codex 不应接受 json_schema")
        except ValueError as exc:
            assert "agy" in str(exc)

        convs_out = agents.list_agy_conversations(limit=5, sort="recent")
        assert "Showing " in convs_out and "最近修改倒序" in convs_out
        # 校验倒序：第 1 条时间戳应 >= 第 2 条时间戳
        conv_dates = re.findall(r"\b(\d{4}-\d{2}-\d{2} \d{2}:\d{2})\b", convs_out)
        assert len(conv_dates) >= 2 and conv_dates[0] >= conv_dates[1], f"对话未按最近修改倒序排列: {conv_dates}"

        # 模拟低配额预警（直接复用缓存验证告警逻辑，不额外发子进程）
        with agents._AGY_QUOTA_LOCK:
            orig_cache = dict(agents._AGY_QUOTA_CACHE)
            agents._AGY_QUOTA_CACHE["ts"] = time.monotonic()
            agents._AGY_QUOTA_CACHE["groups"] = [
                {
                    "name": "Gemini Models",
                    "buckets": [
                        {"window": "weekly", "remaining_fraction": 0.12, "reset_time": "2026-12-20T00:00:00Z"},
                        {"window": "5h", "remaining_fraction": 0.03, "reset_time": "2026-12-19T23:00:00Z"},
                    ],
                }
            ]
        try:
            q_sum, q_warn = agents._get_agy_quota_summary(warn_pct=15, use_cache=True)
            assert "weekly=12.0%" in q_sum and "5h=3.0%" in q_sum
            assert len(q_warn) == 2 and any("严重偏低" in w for w in q_warn) and any("偏低" in w for w in q_warn)
        finally:
            with agents._AGY_QUOTA_LOCK:
                agents._AGY_QUOTA_CACHE.clear()
                agents._AGY_QUOTA_CACHE.update(orig_cache)
        print("[PASS] 14. json_schema 安全校验、list_agy_conversations 倒序列表与低配额预警验证正常")

        # 15. notify.py CLI 入口、白名单/敏感文件拦截与子进程环境变量自动注入（零真实发信）
        s_custom, b_custom = notify.build_custom_email(
            "冒烟\r\n通过",
            "acc=0.95",
            notify_tag="exp_cli",
            stage="Phase 1",
            note="请验收指标",
            recipient="zzuprelearn@gmail.com",
            recipient_alias="zzuprelearn",
        )
        assert s_custom == "[WslDesk-Done][exp_cli] [Phase 1] 冒烟 通过", s_custom
        assert "\r" not in s_custom and "\n" not in s_custom
        assert "--- 接力备注 ---" in b_custom and "请验收指标" in b_custom

        # 不重复拼接前缀
        s_dedup, _ = notify.build_custom_email("[WslDesk-Done] 已完成", notify_tag="exp_dedup")
        assert s_dedup == "[WslDesk-Done][exp_dedup] 已完成", s_dedup

        notify_cli = str((BASE / "notify.py").resolve())
        cfg_raw = json.loads((BASE / "config.json").read_text(encoding="utf-8-sig"))
        app_pwd = str(cfg_raw.get("gmail_notify", {}).get("app_password") or "")
        sec_path = str(cfg_raw.get("secret_path") or "")

        res_list = subprocess.run(
            ["/usr/bin/python3", notify_cli, "--list-recipients"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_list.returncode == 0, f"--list-recipients 失败: {res_list.stderr}"
        assert "zzuprelearn" in res_list.stdout and "abandon" in res_list.stdout and "uestcprelearn" in res_list.stdout
        if app_pwd:
            assert app_pwd not in res_list.stdout and app_pwd not in res_list.stderr
        if sec_path:
            assert sec_path not in res_list.stdout and sec_path not in res_list.stderr

        res_dry = subprocess.run(
            [
                "/usr/bin/python3",
                notify_cli,
                "--dry-run",
                "--to",
                "zzuprelearn",
                "--tag",
                "exp_cli",
                "--stage",
                "Phase 1",
                "--subject",
                "冒烟通过",
                "--note",
                "请验收指标",
                "--body",
                "acc=0.95",
            ],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_dry.returncode == 0, f"--dry-run 失败: {res_dry.stderr}"
        assert "[WslDesk-Done][exp_cli] [Phase 1] 冒烟通过" in res_dry.stdout
        assert "zzuprelearn@gmail.com" in res_dry.stdout
        assert "请验收指标" in res_dry.stdout and "acc=0.95" in res_dry.stdout

        import os as _os

        pipe_env = _os.environ.copy()
        pipe_env["WSLDESK_NOTIFY_TO"] = "abandon"
        pipe_env["WSLDESK_NOTIFY_TAG"] = "env_pipe"
        pipe_env["WSLDESK_JOB_ID"] = "job-demo"
        res_pipe = subprocess.run(
            [
                "/usr/bin/python3",
                notify_cli,
                "--dry-run",
                "--body-file",
                "-",
                "--stage",
                "Epoch 10",
            ],
            cwd="/tmp",
            env=pipe_env,
            input="loss=0.123\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_pipe.returncode == 0, f"env+stdin --dry-run 失败: {res_pipe.stderr}"
        assert "abandon.zw@gmail.com" in res_pipe.stdout
        assert "[WslDesk-Done][env_pipe]" in res_pipe.stdout
        assert "job:job-demo" in res_pipe.stdout and "loss=0.123" in res_pipe.stdout

        res_bad_to = subprocess.run(
            ["/usr/bin/python3", notify_cli, "--to", "hacker@evil.com", "--dry-run"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_bad_to.returncode == 2, f"非白名单应当返回 2，实际 {res_bad_to.returncode}"
        assert "白名单" in res_bad_to.stderr

        res_bad_file = subprocess.run(
            ["/usr/bin/python3", notify_cli, "--body-file", str(BASE / "config.json"), "--dry-run"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_bad_file.returncode == 2, f"读取 config.json 应当返回 2，实际 {res_bad_file.returncode}"

        # 验证 run_command 子进程环境变量注入
        env_out = jobs.run_command(
            f"python3 -u {tmp_script.name} show_env",
            cwd=str(BASE),
            sync_wait_sec=5,
            notify_gmail=False,
            notify_to="zzuprelearn",
            notify_tag="env_check",
        )
        m_env_jid = re.search(r"job_id: (\S+)", env_out)
        assert m_env_jid
        created_jobs.append(m_env_jid.group(1))
        assert f"WSLDESK_NOTIFY_CLI={notify_cli}" in env_out
        assert "WSLDESK_NOTIFY_TO=zzuprelearn" in env_out
        assert "WSLDESK_NOTIFY_TAG=env_check" in env_out
        assert f"WSLDESK_JOB_ID={m_env_jid.group(1)}" in env_out

        # 验证 MCP 工具 send_gmail_notify（dry-run / 白名单拦截）与 list_allowed_roots 提示
        mcp_dry = server.send_gmail_notify(
            "连通性测试",
            body="ok",
            notify_to="zzuprelearn",
            notify_tag="mcp_test",
            stage="Check",
            note="直接测试",
            dry_run=True,
        )
        assert "[WslDesk-Done][mcp_test] [Check] 连通性测试" in mcp_dry
        assert "zzuprelearn@gmail.com" in mcp_dry and "直接测试" in mcp_dry
        try:
            server.send_gmail_notify("blocked", notify_to="hacker@evil.com", dry_run=True)
            raise AssertionError("send_gmail_notify 非白名单应当拒绝")
        except PermissionError:
            pass
        roots_hint = files.list_allowed_roots()
        assert "send_gmail_notify" in roots_hint and "notify.py" in roots_hint
        if app_pwd:
            assert app_pwd not in roots_hint

        # 验证 start_agent_task stage_notify 指令生成与 MCP Schema
        stage_txt = agents._build_stage_notify_instruction("zzuprelearn", "exp_big01")
        assert notify_cli in stage_txt and "--to zzuprelearn" in stage_txt and "--tag exp_big01" in stage_txt
        assert "--status progress" in stage_txt and "config.json" in stage_txt
        if app_pwd:
            assert app_pwd not in stage_txt
        if sec_path:
            assert sec_path not in stage_txt
        start_params = server.mcp._tool_manager._tools["start_agent_task"].parameters
        stage_prop = (start_params.get("properties") or {}).get("stage_notify")
        assert isinstance(stage_prop, dict) and stage_prop.get("default") is False, start_params
        print("[PASS] 15. notify.py CLI 入口、send_gmail_notify 工具、stage_notify 注入与白名单拦截正常")

    finally:
        notify._dispatch_gmail_async = orig_dispatch  # type: ignore[assignment]
        for p in (tmp_file, tmp_script):
            if p.exists():
                p.unlink()
        for jid in created_jobs:
            jdir = jobs.JOBS_DIR / jid
            if jdir.exists():
                shutil.rmtree(jdir, ignore_errors=True)
        for tid in created_tasks:
            tdir = agents.AGENT_TASKS_DIR / tid
            if tdir.exists():
                shutil.rmtree(tdir, ignore_errors=True)
        ho_file = handoff.SESSIONS_DIR / f"{handoff_slug}.json"
        if ho_file.exists():
            ho_file.unlink()

    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    main()
