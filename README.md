# WslDesk — WSL2 Ubuntu 本地控制 MCP 服务端

基于官方 `mcp>=2.0.0` SDK（原生支持 Streamable HTTP 与 `stdio`）的受控本地 MCP 服务端，默认监听 `127.0.0.1:8766`。用于让远程或本地 AI 客户端（`gemini.google.com`、Antigravity / Gemini CLI 等）安全地查看系统状态、读写白名单文件、执行受控 Linux 命令，以及异步调度本地 `agy` / `codex` Agent。

---

## 一、内置工具与安全机制

### 1. 内置 13 个 MCP 工具

| 类别 | 工具名称 | 功能说明 | 安全/运行限制 |
| :--- | :--- | :--- | :--- |
| **系统** | `get_system_status` | 查看内核/主机名、WSL 检测、负载、内存、磁盘、Docker 容器 | 只读 |
| **目录** | `list_allowed_roots` | 查看当前命令模式、写权限开关及白名单根目录 | 只读 |
| **文件** | `list_directory` | 树状列举目录（深度 ≤ 5，条数 ≤ 300） | 仅限 `allowed_dirs`，跳过敏感路径 |
| **文件** | `search_files` | 按文件名关键词或通配符（如 `*.py`）搜索 | 仅限 `allowed_dirs` |
| **文件** | `search_content` | 纯文本/代码全文搜索关键词 | 跳过二进制及超大文件 |
| **文件** | `read_file` | 按行号分页读取文本/代码文件 | 仅限 `allowed_dirs` |
| **文件** | `write_file` | 覆盖或追加写入文件（`overwrite` / `append`） | 受 `allow_write_files` 控制 |
| **命令** | `run_command` | 在白名单工作目录中执行单条命令（默认超时 30 秒） | 受 `command_mode` 与白/黑名单控制 |
| **Agent** | `get_agent_info` | 查看本机 `agy` / `codex` 可用性、模型配置与白名单目录 | 只读 |
| **Agent** | `start_agent_task` | 后台异步启动 `agy` / `codex`（支持 `auto`/`edit`/`readonly` 与 `session_id` 续聊） | `cwd` / `add_dirs` 限制在 `allowed_dirs` 内 |
| **Agent** | `get_agent_task` | 查询后台 Agent 任务状态、`session_id`、回复及日志尾部 | 任务记录存放在 `.agent_tasks` |
| **Agent** | `list_agent_tasks` | 按时间倒序列出最近的 Agent 后台任务 | 最多展示 50 条 |
| **Agent** | `stop_agent_task` | 终止正在运行的 Agent 后台任务 | 仅作用于本服务拉起的任务 |

### 2. 核心安全护栏
* **目录白名单 + 敏感路径硬拦截**：所有文件操作与工作目录均限制在 `allowed_dirs` 内，自动跳过 `.git`、`.venv`、`node_modules`、`.agent_tasks`、`.ssh`、`.gnupg`、`.aws`、`.env`、`*.key`、`*.pem`、`id_rsa` 等敏感目录/文件。
* **命令白名单（`command_mode: "allowlist"`）**：以 `shell=False` 执行，禁止 `;`、`&&`、`||`、`|`、`` ` ``、`$(`、`>`、`<` 及换行符；优先校验 `blocked_subcommands` 再校验 `allowed_commands`。
* **随机私密路径**：`"secret_path": "auto"` 在首次启动时自动生成 256-bit 随机路径 `/mcp/<secret_path>` 并回写 `config.json`。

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
* **`allow_write_files`**：按需设为 `true` 开启文件写入。
* **`allowed_commands` / `blocked_subcommands`**：按需补充编译或文件命令（如 `python3`、`pytest`、`gcc`、`cmake` 等）。注意默认 `blocked_subcommands` 包含 `"chmod"` 且黑名单优先，若需放行须在 `config.json` 中显式配置 `blocked_subcommands` 并移除 `"chmod"`。
* **`allowed_hosts`**：绑定固定公网域名时建议填入对应域名以启用 Host 校验。

> 修改 `config.json` 或 `server.py`（如 `MCPServer` 的 `name`/`title`）后，重启 MCP 服务即可生效；端口与 `secret_path` 不变时无需重启外网隧道。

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
1. 确认 `/etc/wsl.conf` 包含 `[boot]\nsystemd=true`（新修改需在 Windows 执行 `wsl --shutdown` 重启生效）。
2. 基于模板 `wsl-mcp.service.example.txt` 创建用户服务并替换为实际路径：
   ```bash
   mkdir -p ~/.config/systemd/user
   cp wsl-mcp.service.example.txt ~/.config/systemd/user/wsl-mcp.service
   # 编辑 WorkingDirectory 和 ExecStart 为实际目录
   ```
   > 如需在 `systemd` 中调用 `agy` / `codex` 或走本地代理，请在 `[Service]` 段补充 `Environment="PATH=..."`、`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`。
3. 启用并启动服务（可选 `sudo loginctl enable-linger $USER` 在无交互会话时保持运行）：
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now wsl-mcp.service
   systemctl --user status wsl-mcp.service
   ```

---

## 四、公网暴露与接入 Gemini

### 方案 A：Tailscale Funnel（推荐，免费固定域名）
Tailscale Personal Free 支持 Funnel，提供固定 `https://<节点名>.<tailnet>.ts.net` 域名，且不会像免费版 ngrok 那样返回 `ERR_NGROK_6024` HTML 拦截页。

```bash
sudo systemctl enable --now tailscaled
sudo tailscale up
sudo tailscale funnel --bg localhost:8766
tailscale funnel status
```
最终接入地址：`https://<你的节点名>.<你的tailnet>.ts.net/mcp/<secret_path>`。

> 若在 Tailscale 后台修改过机器名，必须重置刷新证书缓存，否则 TLS 握手会报 `tlsv1 alert internal error`：
> ```bash
> sudo tailscale funnel reset && sudo tailscale funnel --bg localhost:8766
> ```

### 方案 B：Cloudflare Tunnel（临时测试或自有域名）
```bash
# 临时随机域名（重启后会变化）
cloudflared tunnel --url http://127.0.0.1:8766
```
若自有域名托管在 Cloudflare DNS，也可使用 Named Tunnel 绑定固定子域名。

### 接入与连通性验证
1. 打开 `gemini.google.com` → **关联应用** → **`+ 自定义`**，填入 `https://<域名>/mcp/<secret_path>`（名称如 `WslDesk`），在对话中输入 `@WslDesk` 测试。
2. 命令行验证 `initialize` 是否返回 `HTTP 200`（如终端有本地代理导致握手异常，可加 `--noproxy '*'`）：
   ```bash
   curl --noproxy '*' -sS -i -X POST "https://<域名>/mcp/<secret_path>" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"verify","version":"0.1"}}}'
   ```

---

## 五、常见问题与补充

1. **为什么 `run_command` 不支持管道、重定向或长时间任务？**
   `allowlist` 模式下禁用 Shell 元字符且默认超时 30 秒。请拆分为单条命令，或改用 `start_agent_task` 委派给本地 `agy` / `codex` 异步执行。
2. **宿主机休眠或 WSL 关闭后还能远程连接吗？**
   需保持 Windows 不休眠、WSL2、`wsl-mcp.service` 与 `tailscaled` 在线。
3. **除了 MCP 中转外，还有什么远程控制 `agy` 的方式？**
   如需在浏览器端直接使用完整多轮交互与权限审批，可直接运行 `agy remote-control start --name wsldesk`（通过 `https://antigravity.google.com` 访问）；若系统依赖本地代理，同样需为 `antigravity-cli-daemon.service` 配置 `HTTP_PROXY` / `HTTPS_PROXY` drop-in。
