# Nerve (`nerve-mcp`)

[![CI](https://github.com/beiqi7/nerve-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/beiqi7/nerve-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-2025--11--25-blue.svg)](https://modelcontextprotocol.io)
[![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#)

> **Give Gemini Web a Linux nervous system.**
>
> 零外部依赖的 Linux 原生多工作区 **Streamable HTTP MCP（`2025-11-25`）** 网关，通过官方 **Gemini Apps Developer Mode**（`gemini.google.com/devmode`）把 Gemini 网页端直接变成你的 Linux 开发与调试 Agent——**纯走 Gemini Web 额度，不劫持 DOM、无需浏览器插件、不消耗任何额外 API 费用**。

---

## 核心特色

1. **多工作区注册表 + 独立 `ro` / `rw` 权限隔离**
   单一固定 HTTPS 端点即可同时挂载多个命名项目（如 `api`、`web`、`docs`），每个工作区独立配置只读（`ro`）或可写（`rw`）硬沙箱，并支持在本机控制台**在线热切换 `ro`/`rw`**，无需重启、无需反复修改 Gemini 网页端的端点配置。
2. **安全模式闭环：改代码 → 启服务 → 测接口 → 看日志**
   - **`job_control`**：异步启动后台长耗时任务（编译、测试、本地 dev server），按字节偏移量（`offset_bytes`）增量拉取日志，支持 `setsid` + `killpg` 整棵进程树终止。
   - **`local_probe`**：严格限定 `127.0.0.1` 的 HTTP/TCP 探测工具（硬禁止公网、禁止自动重定向、**硬禁止探测 Nerve 自身控制端口**防 SSRF），**无需开启自由 Shell 也能直接验证本机 Web 服务接口**。
3. **跨对话持久化项目记忆 + 技术栈自动感知**
   - 每个工作区统一在 `.nerve/` 下维护 `memory.md`（跨对话持久化笔记与 TODO）和 `snapshots/`（原子变更检查点）。
   - `ws_inspect` 首轮自动提取 `package.json` scripts、`Makefile` targets、Python/Go/Rust/Docker 技术栈与项目记忆，新开 Gemini 网页对话立刻接上进度，不再失忆。
4. **智能阅读、完整 Git 审计与 Dry-Run 原子变更**
   - **`file_read`**：单次最多 8 目标，支持**按符号直读**（如 `symbol="Greeter.hello"`，Python AST + Go/Rust/JS/TS/C/C++/Shell）、`grep` 片段抽取、`outline_only`、行区间，以及**大文件（>600 行）自动返回头+尾+符号大纲**的省上下文模式。
   - **只读 Git**：`git_diff` / `git_log` / `git_blame` / `git_show` 四个单一职责工具。
   - **`file_apply`** + **`snapshot_diff`** / **`snapshot_restore`**：内存两阶段校验（任一不匹配零落盘）、`dry_run=true` 先预览完整 diff、`verify="auto"` 写后自动跑测试并返回 `verified`、每次写入自动存检查点（保留最近 50 个）、失配给最近行提示。
5. **本机回环 Web 控制台（默认 `127.0.0.1:8731`）**
   零前端构建、内置暗色管理面板：实时 MCP 调用遥测、在线热开关 `shell_run`、热切换工作区 `ro`/`rw`、网页直接编辑 `.nerve/memory.md`、查看后台任务日志并一键强杀、一键恢复检查点；**任何经隧道或反代（含代理头或非回环 IP）访问一律返回 `403`**。

---

## 架构总览

```mermaid
flowchart LR
    G["<b>Gemini Web</b><br/>gemini.google.com/devmode<br/>Official Streamable HTTP MCP Client<br/>Allow / Deny Confirmation Cards"]
    P["<b>HTTPS Edge</b><br/>Nginx / OpenResty (Recommended)<br/>or Cloudflare Tunnel<br/>Only exposes /mcp/*"]
    N["<b>Nerve (127.0.0.1:8731)</b><br/>Constant-time 256-bit secret path<br/>Multi-Workspace Sandbox (ro / rw)<br/>.nerve/ memory & snapshots<br/>Sync + Async Job Process Groups<br/>Loopback-only LocalProbe"]
    C["<b>Local Web Console</b><br/>http://127.0.0.1:8731/<br/>SSH Tunnel Only (403 on proxy)"]

    G -->|"POST /mcp/&lt;256-bit-key&gt;<br/>MCP 2025-11-25"| P
    P -->|"127.0.0.1:8731/mcp/*"| N
    C <-->|"Direct loopback only"| N
```

---

## 工具清单（默认安全模式 17 个，开启 `--enable-shell` 后 18 个）

> **零多余弹窗设计**：每个工具单一职责（无 `action=`/`kind=` 大杂烩）。所有只读查询、检查/测试、后台日志与快照对比均标注 `readOnlyHint: true`，Gemini **不弹** Allow/Deny 卡片；只有真正写入/改状态的工具才标注 `destructiveHint` 并触发确认。

| 工具名 | 安全注解 | 功能说明 |
|---|---|---|
| `ws_inspect` | `readOnlyHint` | 列出所有工作区、目录树、技术栈/脚本、Git 状态、持久化记忆、运行中任务与检查点（新对话先调一次） |
| `file_read` | `readOnlyHint` | 单次最多 8 目标：`symbol` 符号直读 / `grep` 文件内正则抽取 / `outline_only` / 行区间 / `<=600` 行直读（超长返回头+尾+大纲） |
| `file_search` | `readOnlyHint` | 正则/字面量全文搜索（跳过二进制与构建目录），附上下文行 |
| `git_diff` | `readOnlyHint` | 工作区未提交 diff + 未跟踪文件（可 `staged`、指定 `ref` 或 `paths`） |
| `git_log` | `readOnlyHint` | 最近提交列表（hash/日期/作者/标题） |
| `git_blame` | `readOnlyHint` | 按行追溯最后修改提交（可限定行区间） |
| `git_show` | `readOnlyHint` | 单个提交的元数据、stat 与完整 patch |
| `job_log` | `readOnlyHint` | 增量拉取后台任务输出（`offset_bytes` 续读，返回 `next_offset_bytes`） |
| `snapshot_diff` | `readOnlyHint` | 某检查点各文件与当前内容的 diff（默认最新检查点） |
| `check_run` | `readOnlyHint` | **0 弹窗**执行 `read_only` 白名单检查/测试（`extra_args` 受每个预设的 flag 白名单约束） |
| `local_probe` | `readOnlyHint` | 严格 `127.0.0.1` 的 HTTP/TCP 探活（禁外部 Host、禁重定向、禁 Nerve 自身端口；可选端口白名单） |
| `memory_write` | `destructiveHint: false` | 追加/覆写工作区持久化记忆（`.nerve/memory.md`；读用 `ws_inspect`） |
| `job_stop` | `destructiveHint: false` | 按 `job_id` 终止后台任务（整棵进程组） |
| `file_apply` | `destructiveHint` | 原子多文件编辑/新建/删除 + `dry_run` 预览 + `.nerve/snapshots/` 自动检查点 + `verify="auto"` 写后自动跑测试并报 `verified` |
| `snapshot_restore` | `destructiveHint` | 回滚到某检查点（恢复捕获文件、删除新建文件） |
| `preset_run` | `destructiveHint` | 同步执行可改状态的预设（如 `npm_test`）；只读检查请用 `check_run` |
| `job_start` | `destructiveHint` | 启动后台任务（预设或 bash 命令），返回 `job_id`；配合 `job_log`/`job_stop`/`local_probe` |
| `shell_run` | `destructiveHint` | **默认隐藏且拒绝（`-32601`）**：加 `--enable-shell` 或控制台开启后开放原生 `/bin/bash -lc` |

---

## 使用前提（Gemini 网页端条件）

依据 [Google 官方 Connected Apps Platform 文档](https://developers.google.com/connected-apps/mcp/dev-mode)，接入自定义 MCP 需满足：
1. Gemini 网页端界面语言设为 **English**，开启 **Gemini Apps Activity**；
2. 个人 Google 账号（美区网络环境）；
3. 每次在 Gemini 网页端开启**新对话**时，先输入 `@你的App名称` 显式唤醒一次，同一会话后续无需重复 `@`。

---

## 快速开始

### 1. 克隆仓库（零外部依赖，仅需 Python 3.9+）

```bash
git clone https://github.com/beiqi7/nerve-mcp.git
cd nerve-mcp
chmod +x ./nerve ./scripts/*.sh
```

### 2. 注册工作区

> 安全要求：`nerve.json` 不能位于任何已注册工作区目录内部（若部署在生产环境，建议将配置放到 `/etc/nerve/nerve.json`）。

```bash
./nerve workspace add api /path/to/your/api --mode rw --desc "后端服务" --default
./nerve workspace add docs /path/to/your/docs --mode ro --desc "只读文档"
./nerve workspace list
```

### 3. 启动方式

#### 方式 A：Cloudflare Quick Tunnel（快速试用，免配域名）

```bash
# 安全模式（17 工具，不含 shell_run）
./scripts/start.sh

# 命令行临时指定工作区 + 开启 shell_run（18 工具）
./scripts/start.sh --root demo=/path/to/demo:rw --enable-shell
```

#### 方式 B：固定 HTTPS 域名 + Nginx / OpenResty + systemd（推荐长期使用）

1. 将配置放到工作区之外（例如 `/etc/nerve/nerve.json`），以 systemd 常驻运行：

```ini
[Unit]
Description=Nerve Linux Multi-Workspace MCP Gateway
After=network.target

[Service]
Type=simple
ExecStart=/opt/nerve-mcp/nerve serve \
  --config /etc/nerve/nerve.json \
  --key-file /etc/nerve/secret.key \
  --runtime-dir /var/lib/nerve \
  --log-file /var/lib/nerve/requests.log \
  --host 127.0.0.1 --port 8731
Restart=on-failure
RestartSec=3
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

2. 在 Nginx / OpenResty HTTPS 站点中**只转发 `/mcp/`**（确保控制台 `/`、`/health`、`/abort`、`/api/*` 永不暴露到公网）：

```nginx
location ^~ /mcp/ {
    proxy_pass http://127.0.0.1:8731;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 300s;
    proxy_send_timeout 300s;
    proxy_buffering off;
    client_max_body_size 4m;
}

location / {
    return 404;
}
```

3. 将 `https://你的域名/mcp/<secret.key内容>` 填入 [gemini.google.com/devmode](https://gemini.google.com/devmode) 即可。

### 4. 访问本机回环 Web 控制台

在你的本地电脑执行 SSH 端口转发：

```bash
ssh -L 8731:127.0.0.1:8731 user@your-linux-server
```

然后浏览器打开 `http://127.0.0.1:8731/`，即可实时查看遥测、在线热切工作区 `ro`/`rw`、热开关 `shell_run`、编辑项目记忆、查看后台任务日志与一键强杀、以及一键恢复检查点。

---

## 安全模型

- **256-bit 恒定时间路径鉴权**：`hmac.compare_digest` 校验 43 位 URL-safe Base64 密钥；任何错误路径返回空体 `404`，日志中自动脱敏为 `/mcp/<redacted>`。
- **控制面与数据面硬隔离**：`/`、`/health`、`/abort`、`/api/*` 校验回环来源 IP 且拒绝任何代理转发头（`X-Forwarded-For`、`CF-Connecting-IP`、`X-Real-IP`、`Forwarded` 等），经隧道/反代访问一律 `403`。
- **路径与权限沙箱**：所有文件操作经 `realpath` 校验并拦截 `..` 穿越、符号链接逃逸和 `.git/` / `.nerve/` 访问；文本读写有 4 MiB 上限、二进制/非 UTF-8 文件给出可读错误；`ro` 工作区禁止一切写入、记忆修改、回滚与 `shell_run`。
- **预设执行加固**：只读预设的 `extra_args` 受**按预设 flag 白名单**约束（fail-closed），拒绝任何未白名单的 flag 与裸位置参数，杜绝 `pytest --basetemp=…`、`unittest -s …`、`go test -exec …` 之类越界写/任意执行。
- **SSRF 防护**：`local_probe` 仅允许 `127.0.0.1`，禁用 HTTP 自动重定向，拒绝调用方覆写 `Host` 头，硬拦截探测 Nerve 自身端口；可用 `--probe-port`（或 `nerve.json` 的 `probe_ports`）进一步收紧为端口白名单。
- **密钥随时轮换**：`./nerve rotate-key` 生成新密钥并重启后，旧 URL 立即失效。

---

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
