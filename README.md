# Code Switch

> 用网页管理 Claude Code / Codex / Gemini CLI 的供应商、代理、MCP 和提示词。

## 概览

Code Switch 是适合 Linux 服务器运行的 Web 管理界面 + 本地代理服务。浏览器负责配置，后台进程负责转发，Claude Code / Codex / Gemini CLI 继续通过本机代理访问实际 API 供应商。

它主要解决：

- 多个 AI API 供应商统一配置和切换。
- 供应商失败时自动降级到备用供应商。
- 统计请求量、Token、成本和请求日志。
- 集中管理 MCP、CLI 配置、自定义提示词。

## 运行方式

默认会启动两个监听地址：

| 组件 | 默认地址 | 作用 |
|------|----------|------|
| Web 管理界面 | `127.0.0.1:8080` | 浏览器访问的管理后台 |
| Provider Relay | `127.0.0.1:18100` | CLI / API 客户端实际访问的本机代理 |

生产环境推荐：

- Web 管理界面和 Provider Relay 默认都只监听本机回环地址。
- Caddy / Nginx 对外提供 HTTPS，并反代到本机端口。
- 不直接把 `8080` 裸露到公网。

数据默认写入：

```text
~/.code-switch/
```

常见文件：

- `app.db`、`app.db-wal`、`app.db-shm`：SQLite 数据库和 WAL 文件。
- `users.json`：Web 管理后台用户和密码哈希。
- `claude-code.json`、`codex.json`、`openai-responses.json`、`openai-chat.json`：供应商配置。
- `codex-relay-keys.json`：Provider Relay 的访问 key。
- `provider-pools.json`：供应商池和降级配置。
- `mcp.json`、`prompts.json`：MCP 和提示词。
- `proxy-state/`：各 CLI 的代理开关状态。
- `favicons/`、`icons/`：界面图标缓存。

这个目录包含 API key、relay key、用户凭据哈希等敏感数据，应按私密数据处理。

### 号池支持的协议平台

号池（一个上游 Base URL + 多把密钥，按密钥轮转、拉黑和粘性会话）支持 `openai-responses` 和
`openai-chat` 两种协议的供应商池；`claude`（Anthropic Messages）池目前只支持普通池。
号池保存时只会保留与所在平台匹配的协议端点（`responsesEndpoint` 或 `chatEndpoint`）。

### 模型列表的响应预算

`GET /models` 与 `GET /v1/models` 仍按 relay key 的绑定、池权限和拉黑状态选择供应商。
模型发现的转发链路总预算为 3 秒，单个上游（包括代理连接、响应头和完整响应体）最多等待 2 秒，
响应体最多 4 MiB；这些限制不影响正常推理请求和长流式响应。
托管普通池并行查询上游，到期后返回已经成功取得的模型列表并保留映射、去重和顺序，
不会因为一个慢上游让所有结果一起卡住。没有取得可用列表时可在剩余预算内尝试其他绑定平台，
最终超时返回 HTTP 504 和 `models_timeout`，而不是等待客户端先断开。
模型发现的预算超时不计入推理供应商的自动拉黑；客户端取消也不计入失败次数。

### Codex 模型选择器兼容

Codex 0.174.0 的模型刷新总超时为 5 秒，覆盖客户端认证和目录请求；兼容 HTTPS 网关会被自动探测。
`GET /models` 与 `GET /v1/models` 根据查询参数协商格式：普通请求保持 OpenAI `data` 列表，
带非空 `client_version` 或 `format=codex` 时返回选择器需要的原生 `models` 目录。
托管池可合并原生目录和普通模型列表，继续执行池绑定、当前拉黑状态、模型映射、白名单过滤和去重。
号池保留原有密钥选择和定时开放约束；目录请求不改变推理协议、请求参数或流式转发。

上游已提供的原生能力元数据和指令模板优先保留。普通列表会补齐目录必需字段；未知模型不猜测
上下文窗口、推理档位、图片输入或搜索能力。缺少指令模板时，仅使用中性的编码助手指令
`You are a coding assistant. Follow the user's instructions and use the available tools to complete the task.`，
不冒用具体模型身份。工具输出截断策略为客户端的 10,000 字节限制，不代表模型上下文长度。
上游目录缺失、无效或超时时，可从当前供应商明确配置的模型白名单和精确模型映射生成本地目录；
不会凭空填入默认模型名，不会把通配符当作真实模型，也不会以该兜底掩盖上游的 401、403 或 429。

仅 Codex 目录请求使用有界的进程内缓存：新鲜期 60 秒，之后最多 5 分钟内先返回旧值并后台合并刷新。
缓存按用户、relay key、池配置、供应商配置（包括凭据和映射）、请求版本及请求头隔离；
每次请求先重新验证认证、池权限、拉黑和开放时间，不会直接返回其他池或失效凭据对应的缓存。
缓存最多 32 条，每条最多 1 MiB；缓存命中和本地兜底不会清除推理失败计数。
目录响应同样限制为 1 MiB，并为最终内容生成独立 ETag，支持 `If-None-Match` / HTTP 304。

可选的真实客户端回归只读取模型列表，不发起推理或消耗推理额度：

```bash
CODE_SWITCH_TEST_CODEX_BINARY="$(command -v codex)" go test ./services -run '^TestModelsCatalogCodexAppServer$' -count=1 -v
```

测试使用临时 Codex 配置与本地上游，覆盖正常目录及混有卡住上游的场景，并直接验证 `model/list`
返回 12 个测试模型；不会修改用户的 Codex 配置、登录状态或全局代理设置。

### 号池定时开放

编辑号池时可开启“按星期定时开放”，按周一至周日配置每天的多个开放时段，也可将一天的时段复制到
指定日期（覆盖所选日期的原时段）。所有时间固定为北京时间（UTC+8），未配置的日期全天关闭。
开始和结束均精确到分钟，包含结束的整分钟：`18:00–23:59` 可用到当天 `23:59:59`，
`18:00–18:00` 表示仅开放这一分钟。时段不能跨日；例如晚上十点到次日早晨六点，需要分成
当天 `22:00–23:59` 和次日 `00:00–06:00` 两段。启用时至少配置一个时段；关闭定时限制后
全天开放，并保留已有计划，之后可以再次开启。

服务端在新请求、排队后准备执行以及后续重试发送上游前检查计划。关闭时拒绝调用，已经发送到上游的
请求会继续完成。号池卡片显示服务端判定的开放状态和下次切换时间；状态查询失败时显示未知。
计划保存在 `accountPoolConfig.schedule`，不配置此字段的旧号池仍全天开放。

### 号池代理配置

号池代理不提供任何默认 YAML。用户需要在号池界面上传 YAML；上传后的配置对所有用户可见，
但只有上传者可以删除。其他用户可以仅对自己隐藏某个配置，不会影响共享代理运行时或其他用户。

### 可用性探活的端点解析

可用性监测（`HealthCheckService`）同样以供应商配置的协议端点为准。这里有一个历史坑：
供应商弹窗在 `availabilityConfig.testEndpoint` 为空时会自动写入平台默认值（`openai-responses`
对应 `/responses`），保存后它就变成了一个"显式覆盖"，把 `responsesEndpoint` 挡住，
于是探活打的是平台默认路径——不少网关该路径返回门户 HTML 且状态码 200，而探活只看状态码
（`determineStatus` 不校验响应体），于是绿灯常亮但 API 未必可用。

现在的规则：当 `testEndpoint` 等于平台默认值、且供应商另有协议端点时，以协议端点为准；
用户手填的其他值仍然优先。

### 模型真伪检测（指纹归因）

供应商卡片上的盾牌按钮可以对某个供应商做一次"模型真伪检测"：后端发一条数值生成挑战
（凭第一反应给出约 300 个 1~355 的整数），从回答的数字分布做指纹归因，得到 18 个候选模型的
概率分布；top-1 与用户声称的模型不一致时给出"疑似偷换"。

- **覆盖范围**：`gpt-5.4`、`gpt-5.5`、`gpt-5.6-sol`、`gpt-5.6-terra`、`gpt-5.6-luna`、
  `gpt-6-astra`、`gpt-6-sol`、`gpt-6-luna`、`claude-haiku-4-5-20251001`、`claude-haiku-5-5`、
  `claude-sonnet-4-6`、`claude-sonnet-5`、`claude-sonnet-5-5`、`claude-opus-4-6`、`claude-opus-4-7`、
  `claude-opus-4-8`、`claude-opus-5`、`claude-opus-5-5`。上游指纹库暂不包含 `gpt-6-terra`。
- **模型名归一化**：容忍大小写、vendor 前缀（`openai/gpt-5.4`）与日期/版本后缀
  （`gpt-5.4-2026-01-31`）。**刻意不剥离** `-mini` / `-nano` / `-pro` 这类后缀——它们代表另一个
  型号，剥离后会把"偷换成了更弱的型号"误判成身份一致。歧义（如 `gpt-5.6` 有 3 个候选）一律拒绝。
- **模型映射**：检测时读取供应商自己的 `modelMapping`，用映射后的供应商模型名发起请求，
  用用户选择的标准模型身份与归因结果比对。映射目标可以是任意供应商别名，无须出现在指纹库中。
- **多租户**：`VerifyProviderModel` 只读取调用者自己的供应商，进度与流式事件带 `userID`
  由 SSE 层过滤（见 `services.UserScopedEvent`），跨租户调用在发起网络请求之前就失败。
- **协议与端点**：按平台选择报文形态（`claude` → Anthropic、`openai-responses` → Responses、
  `openai-chat` → Chat），流式被上游拒绝时自动降级为非流式。
  端点解析与 relay 转发共用同一条路径（`Provider.GetEffectiveEndpoint`），
  因此供应商配置的 `responsesEndpoint` / `chatEndpoint` / `apiEndpoint` 都会生效。
- **长度门槛**：参考实现的挑战提示词只有几百 token，部分中转（例如要求请求体达到
  2000 input token 的渠道）会直接 400。命中这类"请求体太小"的拒绝时，会自动带上
  Codex 客户端默认的 `instructions` 重发一次——既是真实 Codex 调用的形态，也自然越过门槛。
  `instructions` 原文来自 openai/codex（Apache-2.0），存放于 `services/codex_default_instructions.txt`。
- **不覆盖号池**：号池（`AccountPoolConfig`）是独立实体，不在 provider 列表里，因此检测只作用于
  普通供应商。要检测号池需要另加入口。
- **来源与许可**：算法与指纹库移植自 [ModelTrace](https://github.com/xqy2006/ModelTrace)（MIT），
  当前同步上游 commit `6cd4a8f`（指纹库 built_at 2026-10-09，共 18 个模型），
  许可证全文与快照信息见 `services/modeltrace/LICENSE`。

免额度回归（用 mock 上游跑通整条链路，不消耗真实额度；需要 `go` 与 `node` 在 PATH 中）：

```bash
bash scripts/mt-e2e/run-e2e.sh          # 非流式
bash scripts/mt-e2e/run-stream-e2e.sh   # 流式 + 实时片段
```

脚本会自建隔离 HOME、建用户、登录、写一个指向 mock 的供应商，然后用带断言的
SSE 订阅校验：进度事件到达、事件载荷不泄漏 `userID`、归因结论为 `gpt-5.4` 且置信度 > 50%。

## 生产约定

执行远程部署前，必须由用户明确提供服务器名称和连接方法。连接方法可以是本机 SSH 配置里的别名，也可以是 `user@host`；如果需要非默认端口、私钥、跳板机或其他 SSH 参数，也必须由用户一并提供，不能根据历史环境自行猜测。

例如：

```bash
ssh <用户提供的 SSH 目标>
```

本文档只使用占位变量，不假设任何固定服务器名、SSH 别名、主机地址或域名。下面的值均应替换为用户为本次操作提供的实际信息：

```bash
REMOTE_SERVER_NAME="<用户提供的服务器名称>"
SSH_TARGET="<用户提供的 SSH 别名或 user@host>"
ADMIN_DOMAIN="<用户提供的 Web 管理域名>"
API_DOMAIN="<用户提供的 API 域名>"
LOCAL_REPO="$(pwd)"
REMOTE_DIR="~/apps/code-switch"
DATA_DIR="~/.code-switch"
SERVICE_NAME="codeswitch.service"
```

后续示例假设 `SSH_TARGET` 已包含在 `~/.ssh/config` 中，或可以直接被 `ssh` 和 `scp` 使用。若用户提供的是其他连接命令，应按用户给出的参数等价调整 `ssh` 和 `scp`，不要把连接细节写死到仓库。

远程本机端口：

- Web 管理界面：`127.0.0.1:8080`
- Provider Relay：`127.0.0.1:18100`

生产权限原则：

- 普通发布只上传构建产物到生产机的 `~/apps/code-switch`。
- 需要 `sudo` 的操作由服务器操作员手动执行。
- 自动化助手或发布脚本不得尝试 `sudo`、`sudo -n`、`systemctl restart`、`systemctl stop`、`systemctl start`。如果发布需要重启，只能在产物替换完成后停止操作，并把下方“操作员重启”命令发给有 sudo 权限的人执行。
- 不用 `kill` / `pkill` 绕过 systemd 管理生产服务。
- 修改 `/etc`、Caddy/Nginx、nftables、防火墙、systemd、apt 安装软件都属于系统级操作。

## 构建

已验证环境：

- Ubuntu 24.04.3 LTS
- Node.js `v24.14.0`
- npm `11.9.0`
- Go `go1.26.1`
- conda 环境 `code-switch-go-build-cgo`

准备 Go 构建环境：

```bash
conda activate code-switch-go-build-cgo
```

如果没有这个环境：

```bash
conda create -y -n code-switch-go-build-cgo -c conda-forge \
  'go=1.26.1' \
  'gcc_linux-64' \
  'gxx_linux-64'
conda activate code-switch-go-build-cgo
```

构建前端：

```bash
cd frontend
npm install
npm run build
cd ..
```

构建后端：

```bash
go test ./...
go build -o codeswitch-web .
```

本地临时运行：

```bash
CODE_SWITCH_WEB_ADDR=127.0.0.1:8080 ./codeswitch-web
```

健康检查：

```bash
curl -fsS http://127.0.0.1:8080/healthz
```

预期：

```json
{"ok":true}
```

## 首次部署

首次部署分两部分：

1. 本地构建并上传产物。
2. 服务器操作员配置 systemd、Caddy 和防火墙。

### 上传产物

```bash
REPO_DIR="$(pwd)"
ARTIFACT_DIR="$(pwd)/.deploy"
mkdir -p "$ARTIFACT_DIR"

cd "$REPO_DIR/frontend"
npm install
npm run build

cd "$REPO_DIR"
go test ./...
go build -o codeswitch-web .

STAMP="$(date +%Y%m%d-%H%M%S)"
SSH_TARGET="<用户提供的 SSH 别名或 user@host>"
REMOTE_DIR="~/apps/code-switch"
FRONTEND_TGZ="$ARTIFACT_DIR/codeswitch-frontend-dist.$STAMP.tgz"

tar -C frontend -czf "$FRONTEND_TGZ" dist
ssh "$SSH_TARGET" "mkdir -p $REMOTE_DIR/frontend"
scp codeswitch-web "$SSH_TARGET:$REMOTE_DIR/codeswitch-web.new"
scp "$FRONTEND_TGZ" "$SSH_TARGET:$REMOTE_DIR/codeswitch-frontend-dist.$STAMP.tgz"

ssh "$SSH_TARGET" "
  set -e
  cd $REMOTE_DIR

  rm -rf frontend/dist.new
  mkdir -p frontend/dist.new
  tar -xzf codeswitch-frontend-dist.$STAMP.tgz -C frontend/dist.new --strip-components=1

  if [ -f codeswitch-web ]; then
    cp codeswitch-web codeswitch-web.bak.$STAMP
  fi
  if [ -d frontend/dist ]; then
    rm -rf frontend/dist.bak.$STAMP
    mv frontend/dist frontend/dist.bak.$STAMP
  fi

  mv frontend/dist.new frontend/dist
  mv codeswitch-web.new codeswitch-web
  chmod +x codeswitch-web
"
```

### systemd 服务

以下命令需要服务器操作员执行：

```bash
REMOTE_DIR="$HOME/apps/code-switch"

sudo mkdir -p "$REMOTE_DIR/frontend"
sudo chown -R "$USER:$USER" "$HOME/apps"

ADMIN_DOMAIN="<用户提供的 Web 管理域名>"
SETUP_TOKEN="$(openssl rand -hex 32)"
echo "CODE_SWITCH_SETUP_TOKEN=$SETUP_TOKEN"

sudo tee /etc/systemd/system/codeswitch.service >/dev/null <<EOF
[Unit]
Description=Code Switch Web Service
After=network.target

[Service]
Type=simple
User=$USER
WorkingDirectory=$REMOTE_DIR
Environment=CODE_SWITCH_WEB_ADDR=127.0.0.1:8080
Environment=CODE_SWITCH_STATIC_DIR=$REMOTE_DIR/frontend/dist
Environment=CODE_SWITCH_PUBLIC_ORIGIN=https://$ADMIN_DOMAIN
Environment=CODE_SWITCH_TRUSTED_PROXIES=127.0.0.1/32,::1/128
Environment=CODE_SWITCH_SETUP_TOKEN=$SETUP_TOKEN
ExecStart=$REMOTE_DIR/codeswitch-web
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable codeswitch.service
```

保存输出的 `CODE_SWITCH_SETUP_TOKEN`。首次公网初始化管理员账号时需要它。

### Caddy 反向代理

以下命令需要服务器操作员执行：

```bash
sudo apt update
sudo apt install -y caddy

sudo cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak.$(date +%Y%m%d-%H%M%S) 2>/dev/null || true

ADMIN_DOMAIN="<用户提供的 Web 管理域名>"
API_DOMAIN="<用户提供的 API 域名>"

sudo tee /etc/caddy/Caddyfile >/dev/null <<EOF
$ADMIN_DOMAIN {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8080
}

$API_DOMAIN {
    # Responses/Chat streaming uses SSE; leave event bytes uncompressed.
    reverse_proxy 127.0.0.1:18100 {
        flush_interval -1
    }
}
EOF

sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

### Nginx 反向代理（SSE）

`/responses`、`/v1/responses` 和流式 `/chat/completions` 会持续返回 SSE。API 域名应单独反代到 Provider Relay 的本机端口，并保持长空闲窗口：

```nginx
server {
    listen 443 ssl http2;
    server_name <API_DOMAIN>;

    # ssl_certificate / ssl_certificate_key 由服务器部署配置提供。
    location / {
        proxy_pass http://127.0.0.1:18100;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Connection "";

        proxy_buffering off;
        proxy_cache off;
        gzip off;

        proxy_connect_timeout 60s;
        proxy_send_timeout 3600s;
        proxy_read_timeout 3600s;
        send_timeout 3600s;
    }
}
```

保持 Nginx 默认的 chunked transfer 行为；不要配置 `chunked_transfer_encoding off`。Relay 会在 SSE 响应中设置 `X-Accel-Buffering: no`、`Cache-Control: no-cache, no-transform`，并在已开始输出后发送保活注释，避免静默流被中间代理提前关闭。

如果服务器使用 nftables 且默认 `policy drop`，需要放行 `80/443`。下面示例保留 SSH、HTTP、HTTPS、ICMP：

```bash
sudo cp /etc/nftables.conf /etc/nftables.conf.bak.$(date +%Y%m%d-%H%M%S)

sudo tee /etc/nftables.conf >/dev/null <<'EOF'
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
        chain input {
                type filter hook input priority filter; policy drop;
                iif "lo" accept
                ct state established,related accept
                ct state invalid drop
                ip protocol icmp accept
                ip6 nexthdr ipv6-icmp accept
                tcp dport { 22, 80, 443 } accept
        }

        chain forward {
                type filter hook forward priority filter; policy drop;
        }

        chain output {
                type filter hook output priority filter; policy accept;
        }
}
EOF

sudo nft -c -f /etc/nftables.conf
sudo nft -f /etc/nftables.conf
```

启动服务：

```bash
sudo systemctl start codeswitch.service
sudo systemctl status codeswitch.service --no-pager -l
```

## 发布

后端通过 `CODE_SWITCH_STATIC_DIR` 从磁盘读取前端构建产物，不会把 `frontend/dist` 打进二进制。

发布执行边界：

- 发布者可以构建、上传、解压、备份和替换 `~/apps/code-switch` 下的产物。
- 发布者可以做不需要 sudo 的检查，例如 `curl http://127.0.0.1:8080/healthz`、`curl http://127.0.0.1:18100/v1/models`、`systemctl is-active codeswitch.service`。
- 发布者不能尝试任何 sudo 操作，也不能尝试重启 systemd 服务。即使认为当前用户可能有免密 sudo，也必须停止并通知操作员手动执行。

发布类型：

- 只改前端：上传 `frontend/dist`，通常不需要重启。
- 改了 Go 后端、路由、数据结构、relay、服务逻辑：上传 `codeswitch-web` 和 `frontend/dist`，然后由操作员重启服务。
- 只改 `cmd/manage-users`：重新构建并替换 `scripts/manage-users-bin`（**不要动同目录的包装脚本 `scripts/manage-users`**），不需要重启服务。

### 纯前端发布

```bash
REPO_DIR="$(pwd)"
ARTIFACT_DIR="$(pwd)/.deploy"
mkdir -p "$ARTIFACT_DIR"

cd "$REPO_DIR/frontend"
npm install
npm run build

STAMP="$(date +%Y%m%d-%H%M%S)"
SSH_TARGET="<用户提供的 SSH 别名或 user@host>"
REMOTE_DIR="~/apps/code-switch"
FRONTEND_TGZ="$ARTIFACT_DIR/codeswitch-frontend-dist.$STAMP.tgz"

tar -C "$REPO_DIR/frontend" -czf "$FRONTEND_TGZ" dist
ssh "$SSH_TARGET" "mkdir -p $REMOTE_DIR/frontend"
scp "$FRONTEND_TGZ" "$SSH_TARGET:$REMOTE_DIR/codeswitch-frontend-dist.$STAMP.tgz"

ssh "$SSH_TARGET" "
  set -e
  cd $REMOTE_DIR

  rm -rf frontend/dist.new
  mkdir -p frontend/dist.new
  tar -xzf codeswitch-frontend-dist.$STAMP.tgz -C frontend/dist.new --strip-components=1

  if [ -d frontend/dist ]; then
    rm -rf frontend/dist.bak.$STAMP
    mv frontend/dist frontend/dist.bak.$STAMP
  fi

  mv frontend/dist.new frontend/dist
"
```

### 后端或全量发布

```bash
REPO_DIR="$(pwd)"
ARTIFACT_DIR="$(pwd)/.deploy"
mkdir -p "$ARTIFACT_DIR"

cd "$REPO_DIR/frontend"
npm install
npm run build

cd "$REPO_DIR"
go test ./...
go build -o codeswitch-web .

STAMP="$(date +%Y%m%d-%H%M%S)"
SSH_TARGET="<用户提供的 SSH 别名或 user@host>"
REMOTE_DIR="~/apps/code-switch"
FRONTEND_TGZ="$ARTIFACT_DIR/codeswitch-frontend-dist.$STAMP.tgz"

tar -C frontend -czf "$FRONTEND_TGZ" dist
ssh "$SSH_TARGET" "mkdir -p $REMOTE_DIR/frontend"
scp codeswitch-web "$SSH_TARGET:$REMOTE_DIR/codeswitch-web.new"
scp "$FRONTEND_TGZ" "$SSH_TARGET:$REMOTE_DIR/codeswitch-frontend-dist.$STAMP.tgz"

ssh "$SSH_TARGET" "
  set -e
  cd $REMOTE_DIR

  rm -rf frontend/dist.new
  mkdir -p frontend/dist.new
  tar -xzf codeswitch-frontend-dist.$STAMP.tgz -C frontend/dist.new --strip-components=1

  if [ -f codeswitch-web ]; then
    cp codeswitch-web codeswitch-web.bak.$STAMP
  fi
  if [ -d frontend/dist ]; then
    rm -rf frontend/dist.bak.$STAMP
    mv frontend/dist frontend/dist.bak.$STAMP
  fi

  mv frontend/dist.new frontend/dist
  mv codeswitch-web.new codeswitch-web
  chmod +x codeswitch-web
"
```

到这里自动发布必须停止。发布者需要把本次 `STAMP` 一并发给服务器操作员。

后端版本首次引入 `request_log` 查询索引和 30 分钟统计汇总时，不能让服务启动过程隐式扫描历史表。新二进制在发现“非空旧表缺少索引”或“统计汇总尚未回填”时会停止启动，并明确提示运行显式维护命令：

```bash
./codeswitch-web migrate-request-log-indexes
```

这个命令不是每次发布的固定步骤。只有满足以下任一条件时才执行：

- 新二进制启动失败，日志明确包含 `request_log index migration required`、`request_log usage rollup is not ready`，并提示运行 `migrate-request-log-indexes`。
- 对尚未完成该迁移的非空旧数据库，发布说明或服务器操作员明确要求提前安排维护迁移。

以下情况不需要执行：

- 新二进制重启后服务正常为 `active`，且 `/healthz` 返回成功。
- 数据库已经完成过该迁移，本次发布没有引入新的数据库迁移要求。
- 仅发布前端或其他不涉及该数据库结构的内容。

正常的后端发布应先由服务器操作员重启并检查服务；只有出现上述明确迁移提示时，才进入后面的维护流程。不要因为命令是幂等的就把它作为例行发布步骤重复运行。

该命令会逐个、幂等地创建缺失索引，并重新生成北京时间当天的 48 个 30 分钟统计桶后标记汇总可用。创建索引可能读取完整 `request_log`，当天汇总回填会读取当天记录；两者都可能增加数据库、WAL 或临时文件占用，因此必须安排维护窗口。迁移前应确认具备可回滚条件，并检查数据库大小和可用磁盘：

```bash
du -sh "$HOME/.code-switch/app.db" "$HOME/.code-switch/app.db-wal" 2>/dev/null || true
df -h "$HOME/.code-switch"
```

迁移命令采用 fail-closed 校验：它会先打印目标 `app.db` 的绝对路径和字节数，只以 `mode=rw` 打开既有数据库，并要求 `request_log` 已存在且至少有一条记录。目标数据库不存在、不是普通文件、缺少 `request_log` 或表为空时，命令会非零退出，不会创建配置目录、数据库、索引或统计汇总。执行前必须核对打印路径确实是生产数据库。新库或空库会在正常启动时只创建空汇总结构和 trigger，并自动标记可用，不会扫描 `request_log`。

流量统计字段和 `traffic_daily`、`traffic_metadata` 两张小表由服务正常启动时自动创建，不需要执行 `migrate-request-log-indexes`。新增 `request_log` 字段使用 SQLite 的 `ALTER TABLE ... ADD COLUMN`，不会扫描历史请求行。API 客户端、每次上游尝试和管理端请求结束后，只有能够明确归类为公网且能够关联到用户的正文流量才会累加到北京时间当天的统计行；本地回环、无法判断网络范围或无法关联用户的事件不会进入日志页统计。日志页分别展示 API 客户端、上游供应商、重试额外和管理端正文的入站/出站累计值，查询只按主键读取当前用户当天的少量聚合行，不回扫 `request_log` 或流量明细。旧版本若已创建 `traffic_event`，升级后的首次启动只接续当天可归因的公网正文并写入迁移标记，之后启动不会再扫描或写入该明细表；旧的网卡统计表会保留但不再读写。正文统计位于反向代理压缩前，不包含 HTTP/TLS 开销，默认保留 30 天。

确认满足迁移执行条件后，下面命令由服务器操作员手动执行。发布者只有在看到明确迁移提示时才需要通知操作员执行。迁移命令必须由 systemd 配置中的服务用户直接运行，不能加 `sudo`，否则会解析到错误的 HOME/数据库路径：

```bash
sudo systemctl stop codeswitch.service
"$HOME/apps/code-switch/codeswitch-web" migrate-request-log-indexes
sudo systemctl start codeswitch.service
sudo systemctl status codeswitch.service --no-pager -l
curl -fsS http://127.0.0.1:8080/healthz
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18100/v1/models
```

如果迁移失败，保持服务停止，先检查错误和磁盘空间；已经成功创建的索引会保留，当天统计汇总只会在事务完整提交后标记可用，排除问题后可直接重跑同一命令。不要在服务在线时运行迁移。

预期：

- `healthz` 返回 `{"ok":true}`。
- 未带 relay key 请求 `127.0.0.1:18100` 返回 `401`。

如果重启后异常，由操作员执行回滚：

```bash
STAMP="<本次发布时间戳，例如 20260706-205801>"
cd ~/apps/code-switch
cp codeswitch-web.bak.$STAMP codeswitch-web
rm -rf frontend/dist
mv frontend/dist.bak.$STAMP frontend/dist
chmod +x codeswitch-web
sudo systemctl restart codeswitch.service
sudo systemctl status codeswitch.service --no-pager -l
```

### 发布管理用户脚本

```bash
REPO_DIR="$(pwd)"
ARTIFACT_DIR="$(pwd)/.deploy"
mkdir -p "$ARTIFACT_DIR"

STAMP="$(date +%Y%m%d-%H%M%S)"
SSH_TARGET="<用户提供的 SSH 别名或 user@host>"
REMOTE_DIR="~/apps/code-switch"
MANAGE_USERS_ARTIFACT="$ARTIFACT_DIR/manage-users-bin.$STAMP"

go build -o "$MANAGE_USERS_ARTIFACT" ./cmd/manage-users
ssh "$SSH_TARGET" "mkdir -p $REMOTE_DIR/scripts"
scp "$MANAGE_USERS_ARTIFACT" "$SSH_TARGET:$REMOTE_DIR/scripts/manage-users-bin.new"

ssh "$SSH_TARGET" "
  set -e
  cd $REMOTE_DIR

  # scripts/manage-users 是包装脚本（见下），绝不能用二进制覆盖它。
  if [ ! -f scripts/manage-users ]; then
    echo 'scripts/manage-users 包装脚本缺失，请先恢复再发布' >&2
    exit 1
  fi
  if [ -f scripts/manage-users-bin ]; then
    cp scripts/manage-users-bin scripts/manage-users-bin.bak.$STAMP
  fi
  mv scripts/manage-users-bin.new scripts/manage-users-bin
  chmod +x scripts/manage-users-bin

  # 冒烟：列表能打出来才算替换成功
  scripts/manage-users list > /dev/null
"
```

服务器上是**包装脚本 + 二进制**两个文件，不要合并成一个：

| 路径 | 内容 | 作用 |
| --- | --- | --- |
| `scripts/manage-users` | 约 471 字节的 `sh` 脚本 | 分发器：Linux x86_64 上 `exec manage-users-bin`，其他平台退回 `go run cmd/manage-users` |
| `scripts/manage-users-bin` | `go build ./cmd/manage-users` 的产物 | 真正干活的二进制，发布时替换的就是它 |
| `scripts/manage-users-bin.bak.<STAMP>` | 上一版二进制 | 回滚用 |

用二进制覆盖 `scripts/manage-users` 会把分发器弄丢（这是踩过的坑）。包装脚本本身除非要改分发逻辑，否则不需要重新上传。

使用：

```bash
cd ~/apps/code-switch
scripts/manage-users list
scripts/manage-users add --username <name>
scripts/manage-users reset-password --username <name>
scripts/manage-users disable --username <name>
scripts/manage-users enable --username <name>
```

密码既支持交互输入，也支持管道输入（用于脚本化建号）：

```bash
printf 'S3cret-Pass\nS3cret-Pass\n' | scripts/manage-users add --username ci-bot
```

## 验证

在服务器本机验证：

```bash
ss -ltnp | grep -E ':(8080|18100) '
curl -fsS http://127.0.0.1:8080/healthz
curl -i -sS -X POST http://127.0.0.1:18100/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{}'
curl -i -sS -X POST http://127.0.0.1:18100/responses \
  -H 'Content-Type: application/json' \
  -d '{}'
```

预期：

- `8080` 和 `18100` 都有监听。
- `healthz` 返回 `{"ok":true}`。
- 未带 relay key 的 API 请求返回 `401`。
- `/chat/completions` 和 `/responses` 不应返回 `404`。

公网验证：

```bash
ADMIN_DOMAIN="<用户提供的 Web 管理域名>"
API_DOMAIN="<用户提供的 API 域名>"

curl -fsS "https://$ADMIN_DOMAIN/healthz"
curl -i -sS -X POST "https://$API_DOMAIN/chat/completions" \
  -H 'Content-Type: application/json' \
  -d '{}'
```


## 使用

首次打开后台：

1. 浏览器打开生产环境 Web 管理域名。
2. 创建管理员账号和密码。
3. 如果是首次公网初始化，输入启动日志或 systemd 配置里的 setup token。
4. 登录后配置供应商。

配置供应商：

1. 点击右上角 `+`。
2. 填写供应商名称、API URL、API Key。
3. 按需配置模型支持、模型映射和供应商池。
4. 保存。

建议至少配置两个供应商，这样自动降级才有意义。

CLI 代理：

- 在主界面为 Claude Code、Codex/OpenAI Responses 或 OpenAI Chat 配置代理。
- 程序会把对应 CLI 配置指向 `127.0.0.1:18100`。
- 关闭代理会恢复原始直连配置。

生成 relay key：

1. 打开 `设置`。
2. 进入 `安全设置`。
3. 点击 `生成 key`。
4. 复制生成出来的 `csk_...` key。

调用示例：

```bash
curl http://127.0.0.1:18100/responses \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5-codex","input":"hello"}'
```

## 故障排查

服务状态：

```bash
sudo systemctl status codeswitch.service --no-pager -l
sudo journalctl -u codeswitch.service -n 160 --no-pager
```

端口监听：

```bash
ss -ltnp | grep -E ':(8080|18100|80|443) '
```

Caddy 状态：

```bash
sudo systemctl status caddy --no-pager -l
sudo journalctl -u caddy -n 120 --no-pager
```

HTTPS 证书申请失败时，优先检查：

- 域名是否解析到当前服务器公网 IP。
- 服务器防火墙是否放行 `80/443`。
- 云厂商安全组或网络 ACL 是否放行 `80/443`。
- Caddyfile 是否包含正确域名。

如果公网 `80/443` 超时而 SSH 正常，常见原因是 nftables 或云防火墙未放行端口。

## 开发

当前开发方式不再是 `wails3 task dev`。

前端：

```bash
cd frontend
npm install
npm run build
```

后端：

```bash
conda activate code-switch-go-build-cgo
go run .
```

常用检查：

```bash
go build ./...
go test ./...
cd frontend && npm run build
```

## 无障碍与自动化测试（ego）

界面按可被无障碍树（accessibility tree）驱动的标准编写，`ego-browser` 之类的自动化工具可以直接
读取语义树完成登录、开关平台页签、填写弹窗表单并断言结果。改动界面时请保持以下约定：

- **表单控件不要嵌在 `<label>` 里**。语义树的序列化遇到"文本全等于自身名称"的 `<label>` 会跳过其子树，
  嵌在里面的 `input/textarea/select` 会整体消失。统一写成
  `<div class="form-field"><label for="id">名称</label><input id="id" …></div>`。
- **图标按钮必须有 `aria-label`**（`data-tooltip` 只是 CSS 气泡，不进入无障碍树）。
- **自定义开关**：`<input type="checkbox" role="switch" :aria-checked>`，并且不能用 `display:none` 隐藏
  （`.mac-switch` / `.pool-mode-option` 已改为 clip 方案），否则键盘和自动化都点不到。
- **不要为了"可点击"把展示型卡片改成 `<button>`**：`style.css` 里那条
  `button:where(:not(…))` 全是 `!important`（`display:inline-flex`、`padding:10px 20px`、
  `flex-direction:row`…），会把卡片的自定义排版整个接管掉（实测：日志页的汇总卡片从
  312×121 塌成 60×34）。这类卡片保持 `<article>`/`<div>` 原标签即可；确实要真按钮，
  就得把类名加进那条规则的 `:not()` 列表。顺带一提，`<article role="button">` 会被 axe
  的 `aria-allowed-role` 判为不合规，别用它绕。
- **弹窗**用 `BaseModal`（HeadlessUI 提供 `role="dialog"`/`aria-modal`/焦点陷阱），并通过 `test-id` 传入稳定钩子。
- **Toast** 带 `role="status|alert"`、`data-testid="toast"`、`data-toast-type`、`data-state`，可以稳定等待。
- **`data-testid` 命名**：`login-*`、`tab-<platform>`、`subtab-providers|pools`、
  `provider-*`（新增/编辑/删除、表单字段、`modal-save`/`modal-cancel`、`provider-modeltrace`）、
  `pool-*`（`pool-create-open`、`pool-save`、`pool-cancel`、`pool-delete-confirm`、
  `pool-account-*`、`member-level`、`member-enabled`）、`special-rule-*`、
  `modeltrace-*`（`modeltrace-models`、`modeltrace-model-chip`、`modeltrace-verify`、
  `modeltrace-progress`、`modeltrace-stream`、`modeltrace-result`、`modeltrace-verdict`、
  `modeltrace-bars`、`modeltrace-retry`、`modeltrace-close`）、
  `logs-*`、`keys-*`、`costs-*`、`console-*`、`setting-*`、`toast`。
  列表项同时带业务 id，例如 `data-provider-id`、`data-pool-id`、`data-key-id`、`data-log-id`、`:data-rule-index`。
- **`data-testid` 不要互为子串**：`loc=testid:foo` 是子串匹配，`foo` 会同时命中 `foo-bar`。
  需要精确匹配时用 `loc=testid:exact:foo`；新增钩子时请避免 `a` 是 `b` 的子串。
  这条约定由 `frontend/tests/testidContracts.test.ts` 全量扫静态 testid 做两两子串检查，
  `npm run test` 会直接失败并打印冲突对。

改动界面后建议跑一遍无障碍审计（`frontend/dist` 由后端静态目录提供）：

```bash
# 1) 构建并在隔离 HOME 下起一个测试实例
cd frontend && npm run build && cd ..
mkdir -p /tmp/cs-a11y/home
go build -o /tmp/cs-a11y/codeswitch .
HOME=/tmp/cs-a11y/home CODE_SWITCH_WEB_ADDR=127.0.0.1:18080 CODE_SWITCH_RELAY_ADDR=127.0.0.1:18199 /tmp/cs-a11y/codeswitch

# 2) 用 ego 打开 http://127.0.0.1:18080/ ，或注入 axe-core 跑一遍
#    curl -sL -o frontend/dist/axe.min.js https://cdn.jsdelivr.net/npm/axe-core@4.10.2/axe.min.js
#    然后在页面里 axe.run(document, { resultTypes: ['violations'] })
```

当前版本首页、日志、费用、控制台、密钥、设置、供应商/号池弹窗、模型真伪检测弹窗
（空闲 / 选中 / 检测中 / 一致 / 疑似偷换 / 失败 六种状态，浅色与深色两套主题）的 axe 违规均为 0。

> **`:global()` 只能整条选择器使用**：`@vue/compiler-sfc` 遇到 `:global(html.dark) .foo` 只会保留
> `html.dark`，**把 `.foo` 整段丢掉**，规则会落到 `<html>` 上而目标元素完全拿不到样式。
> 深色覆盖一律写成普通选择器 `html.dark .foo`（scoped 会把 `[data-v-x]` 追加到 `.foo` 上）。

## 技术栈

| 层级 | 技术 |
|------|------|
| 后端 | Go + Gin + SQLite |
| 前端 | Vue 3 + TypeScript + Vite |
| 通信 | HTTP RPC + SSE |
| 数据目录 | `~/.code-switch/` |

## 开源协议

MIT License

---

问题反馈：<https://github.com/Rogers-F/code-switch-R/issues>
