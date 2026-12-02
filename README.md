# WSL Ubuntu 本地控制 MCP（WSLBook）部署与使用指南

这是一个专为 **WSL2 Ubuntu** 设计的受控本地 MCP 服务端，默认监听 `127.0.0.1:8766`（基于官方 `mcp>=2.0.0` SDK，原生支持 Streamable HTTP 与 `stdio`），用于让远程或本地 AI 客户端（如 `gemini.google.com` 自定义应用、Antigravity / Gemini CLI 等）安全地查看系统状态、读写白名单项目文件并执行受控 Linux 命令。

---

## 一、内置工具与安全机制

### 1. 提供的 8 个 MCP 工具
| 工具名称 | 功能说明 | 安全限制 |
| :--- | :--- | :--- |
| `get_system_status` | 查看系统内核/主机名、WSL 检测、负载、内存、磁盘、运行中 Docker 容器 | 只读 |
| `list_allowed_roots` | 查看当前命令模式、写权限开关及白名单目录列表 | 只读 |
| `list_directory` | 树状列举白名单目录文件与子目录（深度上限 5，条数上限 300） | 仅限 `allowed_dirs`，自动跳过敏感目录/文件 |
| `search_files` | 按关键词或通配符（如 `*.py`）搜索白名单内文件名 | 仅限 `allowed_dirs` |
| `search_content` | 在白名单纯文本/代码文件中全文搜索关键词 | 跳过二进制及超大文件 |
| `read_file` | 按行号分页读取白名单内的文本/代码文件 | 仅限 `allowed_dirs` |
| `write_file` | 覆盖或追加写入白名单内的文件 | 受 `allow_write_files` 开关控制 |
| `run_command` | 在白名单工作目录中执行受控 Linux 命令（超时默认 30 秒） | 受 `command_mode`、`allowed_commands` 与 `blocked_subcommands` 控制 |

### 2. 安全护栏
* **目录白名单 + 敏感路径硬拦截**：所有文件读写与命令工作目录均限制在 `allowed_dirs` 内，并永久拦截 `.ssh`、`.gnupg`、`.aws`、`/etc/shadow`、`.env`、`*.key`、`*.pem`、`id_rsa` 等敏感路径与文件。
* **命令白名单（`command_mode: "allowlist"`）**：以 `shell=False` 执行命令，严格禁止 `;`、`&&`、`||`、`|`、`` ` ``、`$(`、`>`、`<` 等 Shell 注入字符，仅允许白名单内的主命令。
* **随机私密路径**：首次启动自动生成 256-bit 随机路径 `/mcp/<secret_path>` 并写回 `config.json`。

---

## 二、全流程本地部署步骤

### 第 1 步：准备环境与项目依赖
确保 WSL Ubuntu 已安装 Python 3 与 `venv`：
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip unzip
```

进入项目目录并赋予启动脚本可执行权限：
```bash
cd /root/codes/MCP/wsl-ubuntu-mcp
chmod +x start_wsl.sh
```

创建独立虚拟环境并安装依赖（`./start_wsl.sh` 首次运行也会自动执行这一步）：
```bash
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
```

---

### 第 2 步：创建并配置 `config.json`
复制示例配置：
```bash
cp config.example.json config.json
```

按实际需求编辑 `config.json`：
1. **设置白名单目录（`allowed_dirs`）**：改为真实存在的目录，例如：
   ```json
   "allowed_dirs": ["/root/codes"]
   ```
2. **保留随机路径自动生成**：`"secret_path": "auto"`（首次启动会自动生成固定随机字符串并回写到 `config.json`）。
3. **按需开启文件写入权限**：
   ```json
   "allow_write_files": true
   ```
4. **按需扩充开发命令（Python / C / C++ / CMake 等）与 `chmod`**：
   - 在 `allowed_commands` 中添加常用工具，例如：
     - Python：`python`、`python3`、`pip`、`pip3`、`uv`、`pytest`、`ruff`、`mypy`、`black`
     - C / C++ / CMake：`gcc`、`g++`、`cc`、`c++`、`clang`、`clang++`、`cmake`、`ctest`、`ninja`、`make`、`pkg-config`、`ar`、`ld`、`gdb`、`nm`、`objdump`、`readelf`、`strip`、`ldd`
     - 文件与权限：`stat`、`file`、`diff`、`tree`、`mkdir`、`touch`、`cp`、`mv`、`chmod`、`tar`、`unzip`
   - **重要提示**：`server.py` 默认的 `blocked_subcommands` 中包含 `"chmod"`，而程序会优先检查黑名单。如果需要允许 `chmod`，必须在 `config.json` 中显式配置 `blocked_subcommands` 并从中移除 `"chmod"`（同时继续保留拦截 `rm`、`mkfs`、`dd`、`shutdown`、`reboot`、`passwd`、`su`、`sudo`、`chown`、`kill` 等高危命令）。

> **注意**：`server.py` 仅在启动时加载一次 `config.json`，**每次修改配置后都需要重启 MCP 服务**才能生效（只要不改端口与 `secret_path`，无需重启外网隧道）。

---

### 第 3 步：自定义服务显示名称（可选）
如需修改 MCP 客户端中显示的名称，编辑 `server.py` 中的 `MCPServer` 定义（例如改为 `WSLBook`）：
```python
mcp = MCPServer(
    name="WSLBook",
    title="WSLBook",
    ...
)
```
修改后重启 MCP 服务即可生效。

---

### 第 4 步：启动本地 MCP 服务

#### 方式 A：直接前台启动（适合调试）
```bash
cd /root/codes/MCP/wsl-ubuntu-mcp
./start_wsl.sh
```
启动后会打印本地地址（包含自动生成的 `secret_path`）：
```text
本地地址: http://127.0.0.1:8766/mcp/<secret_path>
```

#### 方式 B：本地 `stdio` 模式（免隧道，直接给本地客户端用）
```bash
/root/codes/MCP/wsl-ubuntu-mcp/.venv/bin/python /root/codes/MCP/wsl-ubuntu-mcp/server.py --stdio
```

#### 方式 C：在 WSL2 中配置 `systemd` 后台常驻（推荐用于长期远程使用）
1. 确认 `/etc/wsl.conf` 中已开启 systemd：
   ```ini
   [boot]
   systemd=true
   ```
   （如刚修改过 `/etc/wsl.conf`，需在 Windows PowerShell 运行 `wsl --shutdown` 后重启 WSL 生效。）
2. 复制服务模板并**修改为实际项目路径**（模板 `wsl-mcp.service.example` 默认写的是 `%h/wsl-ubuntu-mcp`，如果项目位于 `/root/codes/MCP/wsl-ubuntu-mcp` 等路径，请同步调整 `WorkingDirectory` 和 `ExecStart`）：
   ```bash
   mkdir -p ~/.config/systemd/user
   cp /root/codes/MCP/wsl-ubuntu-mcp/wsl-mcp.service.example ~/.config/systemd/user/wsl-mcp.service
   # 编辑 ~/.config/systemd/user/wsl-mcp.service，将路径改为实际目录
   systemctl --user daemon-reload
   systemctl --user enable --now wsl-mcp.service
   systemctl --user status wsl-mcp.service
   ```

---

### 第 5 步：暴露公网 HTTPS 入口（推荐 Tailscale Funnel 免费固定域名）

要让 `gemini.google.com` 等网页端调用本地 `127.0.0.1:8766`，需要一个可访问的公网 HTTPS 入口。

#### 方案 A：Tailscale Funnel（免费、无需购买域名、地址永久固定，推荐）
Tailscale 个人免费版（Personal Free）永久包含 Funnel 功能，会分配固定不变的 `https://<节点名>.<tailnet>.ts.net` 域名，且不会像免费版 ngrok 那样注入拦截警告页阻断 MCP 请求。

1. **启动并登录 Tailscale**：
   ```bash
   sudo systemctl enable --now tailscaled
   sudo tailscale up
   ```
   按终端提示打开链接完成登录授权。
2. **开启后台 Funnel 转发本地 `8766` 端口**：
   ```bash
   sudo tailscale funnel --bg localhost:8766
   ```
   （首次使用若提示未开启 Funnel 权限，点击终端给出的直达链接在网页端确认启用即可；`--bg` 会持久化保存配置，重启后自动恢复。）
3. **单独自定义远端域名（可选，不影响本机 hostname）**：
   - 如希望域名与本机系统名不同（例如本机保持 `zhangsongwei`，公网域名希望用 `wslbook.<tailnet>.ts.net`）：
     1. 打开 [Tailscale Machines 后台](https://login.tailscale.com/admin/machines)，找到对应机器 → `...` → **Edit machine name**，取消勾选自动跟随 OS hostname 并改为新名字（如 `wslbook`）。
     2. **改名后必须刷新本地 Funnel 缓存**（否则会继续沿用旧域名导致 TLS 握手报 `tlsv1 alert internal error`）：
        ```bash
        sudo tailscale funnel reset
        sudo tailscale funnel --bg localhost:8766
        ```
4. **查看生效状态与域名**：
   ```bash
   tailscale funnel status
   ```
5. 最终固定公网接入地址为：
   ```text
   https://<你的节点名>.<你的tailnet>.ts.net/mcp/<secret_path>
   ```

#### 方案 B：Cloudflare Tunnel（适合临时试点或自有域名）
* **临时快速隧道（无账号免域名，但每次重启都会更换随机域名）**：
  ```bash
  curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb -o /tmp/cloudflared.deb
  sudo dpkg -i /tmp/cloudflared.deb
  cloudflared tunnel --url http://127.0.0.1:8766
  ```
  记下输出的 `https://xxxx.trycloudflare.com`，拼接 `/mcp/<secret_path>` 使用。
* **固定域名隧道（Named Tunnel）**：如自有域名已免费托管至 Cloudflare DNS，可通过 `cloudflared tunnel login` → `create` → `route dns` → `run` 绑定永久固定子域名（并建议在 `config.json` 的 `allowed_hosts` 中填入该域名开启 Host 校验）。

> **说明**：不推荐使用免费版 `ngrok` 的静态域名暴露 MCP 服务，因为其免费版默认会对请求返回 HTML 拦截警告页（`ERR_NGROK_6024`），而网页端自定义 MCP 无法注入 `ngrok-skip-browser-warning` 请求头，会导致连接失败。

---

### 第 6 步：接入 Gemini 并验证连通性

#### 1. 添加到 Gemini
1. 打开 `gemini.google.com` → **关联应用** → 点击 **`+ 自定义`**。
2. 填入完整地址：`https://<你的固定域名>/mcp/<secret_path>`，名称填 `WSLBook`（或自定义名称）。
3. 在聊天框输入 **`@WSLBook`** 即可测试，例如：
   > 帮我查看一下当前 WSL Ubuntu 的系统负载、内存和磁盘占用，顺便看看白名单目录里有哪些项目。

#### 2. 命令行验证（排查连通性）
可通过 `curl` 直接测试 `initialize` 与 `tools/list` 接口是否返回 `HTTP 200`（如终端设置了本地 HTTP 代理环境变量导致 SSL 握手异常，可加 `--noproxy '*'` 绕过本地代理直连测试）：
```bash
curl --noproxy '*' -sS -i -X POST "https://<你的固定域名>/mcp/<secret_path>" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"verify","version":"0.1"}}}'
```

---

## 三、常见注意事项与排错

1. **为什么远端改名后访问报 `tlsv1 alert internal error`？**
   在 Tailscale 后台重命名机器后，本地 `tailscale funnel` 配置仍缓存旧域名，执行 `sudo tailscale funnel reset && sudo tailscale funnel --bg localhost:8766` 即可重新签发新域名证书。
2. **为什么添加了 `"chmod"` 到 `allowed_commands` 仍然提示不允许？**
   检查 `config.json` 是否显式覆盖了 `blocked_subcommands` 并移除了 `"chmod"`，否则会命中 `server.py` 内置默认黑名单。
3. **为什么远程不能执行管道、重定向或长时间交互式任务？**
   默认 `allowlist` 模式为防命令注入禁用了 `|`、`&&`、`;`、`>` 等符号，且 `run_command` 为非交互式执行（默认超时 30 秒）；请拆分为单条明确命令执行。
4. **宿主机休眠或 WSL 关闭怎么办？**
   只要 Windows 宿主机保持开机不休眠、WSL2 与 `wsl-mcp` 服务保持运行、`tailscaled` 在线，即可随时远程操控；若宿主机关机或休眠，则需本地唤醒。

---

## 四、本机部署与扩展实践记录（WslDesk）

以下为当前机器（用户 `zsw`）完成本地部署、公网暴露及远程 CLI 方案评估的实践总结：

### 1. 本机服务部署与命名调整
* **实际部署目录**：`/home/zsw/env/WLSDesk`，虚拟环境 `.venv` 已安装 `mcp==2.3.0`，`start_wsl.sh` 已添加可执行权限。
* **白名单配置（`config.json`）**：`allowed_dirs` 已设置为 `/home/zsw/env`、`/home/zsw/work`、`/home/zsw/codes`，`allow_write_files` 为 `true`。
* **服务显示名称（`server.py`）**：已将 `MCPServer` 的 `name` 与 `title` 修改为 `WslDesk`。
* **用户级常驻服务**：已创建 `~/.config/systemd/user/wsl-mcp.service` 并执行 `systemctl --user enable --now wsl-mcp.service`，本地监听 `127.0.0.1:8766`。
  * *(可选)* 如需在无交互登录会话时也保持 `--user` 服务运行，可执行 `sudo loginctl enable-linger zsw`。

### 2. Tailscale Funnel 公网 HTTPS 暴露
* 本机 Tailscale 节点域名为 `wsldesk.tail2b4dff.ts.net`。
* 因旧主机名（`hc-202511071034`）残留有 `tailscale serve` 规则，通过先重置再开启 Funnel 完成证书与域名绑定：
  ```bash
  sudo tailscale funnel reset
  sudo tailscale funnel --bg localhost:8766
  tailscale funnel status
  ```
* 公网接入地址为 `https://wsldesk.tail2b4dff.ts.net/mcp/<secret_path>`（`<secret_path>` 见本地 `config.json`）。
* 已通过 `curl` 实测 `initialize`（返回 `HTTP/2 200`，`serverInfo.name` 为 `WslDesk`）与 `tools/list`（返回全部 8 个 MCP 工具）。

### 3. 通过 MCP 调用本地 `agy`（Gemini 模型）与原生远程控制对比

#### 方案 1：由 `WslDesk` MCP 封装调用本地 `agy` CLI
* **当前默认限制**：`config.json` 的 `allowed_commands` 未包含 `agy`、`command_timeout_sec` 上限为 30 秒、`run_command` 在 `allowlist` 模式下禁止换行符与 Shell 元字符，且 `systemd --user` 默认 `PATH` 不含 `/home/zsw/.local/bin`，也缺少代理环境变量。
* **可行改造思路**：`agy`（`/home/zsw/.local/bin/agy`）支持 `-p`/`--print` 非交互模式、指定 Gemini 模型（`--model`）、执行模式（`--mode plan|accept-edits|auto` 或 `--dangerously-skip-permissions`）以及通过 `-r <conversation_id>` / `-c` 保持连续对话。
  * 如需在 `gemini.google.com` 等 MCP 客户端中调度 `agy` 执行较长任务，建议在 `server.py` 新增专用工具，采用“**后台异步启动任务 + 状态/结果轮询**”方式并注入 `PATH` 与代理变量，同时按需使用 `--sandbox` 控制子进程权限边界（避免绕过 `WslDesk` 的目录/命令白名单后拥有过多系统权限）。

#### 方案 2：直接使用 `agy` 原生远程服务（`agy remote-control`）
* **适用场景**：无需经过 `WslDesk` 中转，直接在浏览器端（`https://antigravity.google.com`）与本机 `agy` 进行完整的多轮对话、任务规划与本地执行，并支持权限审批与通知。
* **本机已启用配置**：
  * 已执行 `agy remote-control start --name wsldesk` 注册 `~/.config/systemd/user/antigravity-cli-daemon.service`。
  * **代理排错记录**：本机访问 Google 服务依赖本地代理 `http://127.0.0.1:7897`，由于 `systemd --user` 默认不继承终端代理环境变量，服务最初报 `context deadline exceeded` 并卡在登录提示。通过创建 `~/.config/systemd/user/antigravity-cli-daemon.service.d/proxy.conf` 写入以下内容并重启后，已正常鉴权上线：
    ```ini
    [Service]
    Environment="HTTP_PROXY=http://127.0.0.1:7897"
    Environment="HTTPS_PROXY=http://127.0.0.1:7897"
    Environment="NO_PROXY=localhost,127.0.0.1,::1,*.local"
    ```
