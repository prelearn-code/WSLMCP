# WslDesk — WSL2 Ubuntu 本地控制 MCP 服务端

基于官方 `mcp>=2.0.0` SDK（原生支持 Streamable HTTP 与 `stdio`）的受控本地 MCP 服务端，默认监听 `127.0.0.1:8766`。用于让远程或本地 AI 客户端（`gemini.google.com`、Antigravity / Gemini CLI 等）安全地查看系统状态、读写与精确编辑白名单文件、执行受控 Linux 命令（支持长任务自动转后台与增量观察）、异步调度本地 `agy` / `codex` Agent，以及保存轻量级跨对话任务交接。

---

## 一、内置工具与安全机制

### 1. 内置 19 个 MCP 工具

| 类别 | 工具名称 | 功能说明 | 安全/运行限制 |
| :--- | :--- | :--- | :--- |
| **系统** | `get_system_status` | 查看内核/主机名、WSL 检测、负载、内存、磁盘、Docker 容器 | 只读 |
| **目录** | `list_allowed_roots` | 查看当前命令模式、写权限开关、Job 参数及白名单根目录 | 只读 |
| **文件** | `list_directory` | 树状列举目录（深度 ≤ 5，条数 ≤ 300） | 仅限 `allowed_dirs`，跳过敏感路径 |
| **文件** | `search_files` | 按文件名关键词或通配符（如 `*.py`）搜索 | 仅限 `allowed_dirs` |
| **文件** | `search_content` | 纯文本/代码全文搜索关键词 | 跳过二进制及超大文件 |
| **文件** | `read_file` | 按行号分页读取文本/代码文件，返回 `sha256` 短指纹 | 仅限 `allowed_dirs` |
| **文件** | `write_file` | 覆盖或追加写入文件（`overwrite` / `append`） | 受 `allow_write_files` 控制 |
| **文件** | `edit_file` | 精确局部替换（要求 `old_text` 唯一命中，支持 `expected_sha256` 乐观锁并返回 diff） | 受 `allow_write_files` 控制 |
| **命令/Job** | `run_command` | 执行受控命令；超出 `sync_wait_sec`（默认 15s）自动转后台 Job 并返回 `job_id` | 受 `command_mode`、白/黑名单与 `max_job_runtime_sec` 控制 |
| **命令/Job** | `observe_job` | 有界等待（0–25s）并按字节偏移增量读取后台 Job 输出与状态 | 读取 `.jobs/<job_id>/` |
| **命令/Job** | `list_jobs` | 按时间倒序列出最近的普通命令 Job（支持按状态筛选） | 最多展示 50 条 |
| **命令/Job** | `stop_job` | 按进程组（`killpg`）终止正在运行的后台 Job 及其子进程树 | 仅作用于本服务拉起的 Job |
| **Agent** | `get_agent_info` | 查看本机 `agy` / `codex` 可用性、模型配置与白名单目录 | 只读 |
| **Agent** | `start_agent_task` | 后台异步启动 `agy` / `codex`（支持 `auto`/`edit`/`readonly` 与 `session_id` 续聊） | `cwd` / `add_dirs` 限制在 `allowed_dirs` 内 |
| **Agent** | `get_agent_task` | 查询后台 Agent 任务状态、`session_id`、回复及日志尾部，支持 `wait_sec`（0–25s）有界等待 | 任务记录存放在 `.agent_tasks` |
| **Agent** | `list_agent_tasks` | 按时间倒序列出最近的 Agent 后台任务 | 最多展示 50 条 |
| **Agent** | `stop_agent_task` | 按进程组终止正在运行的 Agent 后台任务 | 仅作用于本服务拉起的任务 |
| **交接** | `save_handoff` | 保存项目的跨对话进度摘要、决策约束、待办及关联 Job / Agent 任务 ID | 存放在 `.sessions/<project>.json` |
| **交接** | `load_handoff` | 读取项目交接摘要并自动刷新关联 Job / Agent 任务实时状态（留空列举全部） | 只读 |

### 2. 核心安全护栏
* **目录白名单 + 敏感路径硬拦截**：所有文件操作与工作目录均限制在 `allowed_dirs` 内，自动跳过 `.git`、`.venv`、`node_modules`、`.agent_tasks`、`.jobs`、`.sessions`、`.ssh`、`.gnupg`、`.aws`、`.env`、`*.key`、`*.pem`、`id_rsa` 等敏感目录/文件。
* **命令白名单（`command_mode: "allowlist"`）**：以 `shell=False` 执行，禁止 `;`、`&&`、`||`、`|`、`` ` ``、`$(`、`>`、`<` 及换行符；优先校验 `blocked_subcommands` 再校验 `allowed_commands`。
* **随机私密路径**：`"secret_path": "auto"` 在首次启动时自动生成 256-bit 随机路径 `/mcp/<secret_path>` 并回写 `config.json`。

### 3. 代码结构
* `server.py`：MCP 服务入口与 19 个工具注册。
* `security.py`：配置加载、路径白名单与命令安全校验。
* `files.py`：目录浏览、基于 `rg` 的高速带超时搜索、读写与 `edit_file` 精确编辑。
* `jobs.py`：受控命令执行、超时自动转后台 Job、后台 Watcher 精准记时、增量日志游标与进程组清理。
* `agents.py`：本地 `agy` / `codex` 后台调度、后台 Watcher、进度观测（`progress_tail`）、超长 Prompt 保护与重启后进程组清理。
* `notify.py`：任务结束异步通知（纯标准库实现，支持 Telegram / 飞书 / ntfy / Bark / 通用 Webhook）。
* `handoff.py`：轻量级跨对话任务交接（`.sessions/`）。
* `test_upgrade.py`：本地回归自检脚本（运行 `.venv/bin/python test_upgrade.py`）。

---

## 二、快速部署与配置

### 1. 准备环境与配置文件
确保 Ubuntu 已安装 `python3`、`python3-venv` 与 `python3-pip`：
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
cd /path/to/WLSDesk
chmod +x start_wsl.sh
cp config.example.json config.json
```

### 2. 编辑 `config.json`
* **`allowed_dirs`**：必填，改为真实存在的目录（如 `["/home/<user>/work"]`）。
* **`secret_path`**：保持 `"auto"`，首次启动会自动回写固定随机字符串。
* **`allow_write_files`**：按需设为 `true` 开启 `write_file` 与 `edit_file`。
* **`default_sync_wait_sec` / `max_job_runtime_sec` / `max_concurrent_jobs`**：控制普通命令默认同步等待秒数（默认 15s）、后台 Job 最长运行秒数（默认 1800s）与最大并发数（默认 5）。
* **`allowed_commands` / `blocked_subcommands`**：按需补充编译或文件命令（如 `python3`、`pytest`、`gcc`、`cmake` 等）。注意默认 `blocked_subcommands` 包含 `"chmod"` 且黑名单优先。
* **`allowed_hosts`**：绑定固定公网域名时建议填入对应域名与本地端口（如 `["127.0.0.1:8766", "localhost:8766", "xxx.ts.net"]`）以启用 DNS Rebinding 防护。
* **`notify`**：可选任务结束推送配置（支持 `telegram` / `feishu` / `ntfy` / `bark` / `generic`）。普通短命令不刷屏，仅转入后台或耗时超过 `min_job_duration_sec`（默认 30s）的 Job 以及异步 Agent 任务结束时推送。

> 修改配置或代码后，重启 MCP 服务即可生效；端口与 `secret_path` 不变时无需重启外网隧道。

---

## 三、启动服务

### 1. 前台启动（调试用）
首次运行 `./start_wsl.sh` 会自动创建 `.venv` 并安装 `requirements.txt`：
```bash
./start_wsl.sh
# 启动后输出: http://127.0.0.1:8766/mcp/<secret_path>
```

### 2. 本地 `stdio` 模式（免隧道）
```bash
/path/to/WLSDesk/.venv/bin/python /path/to/WLSDesk/server.py --stdio
```

### 3. `systemd --user` 后台常驻（推荐）
```bash
systemctl --user daemon-reload
systemctl --user enable --now wsl-mcp.service
systemctl --user status wsl-mcp.service
```

---

## 四、公网暴露与接入 Gemini

### 方案 A：Tailscale Funnel（推荐，免费固定域名）
```bash
sudo systemctl enable --now tailscaled
sudo tailscale up
sudo tailscale funnel --bg localhost:8766
tailscale funnel status
```
最终接入地址：`https://<你的节点名>.<你的tailnet>.ts.net/mcp/<secret_path>`。

### 方案 B：Cloudflare Tunnel（临时测试或自有域名）
```bash
cloudflared tunnel --url http://127.0.0.1:8766
```
