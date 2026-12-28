# CredMonitor

面向内网的 TLS 证书监控看板。支持 DNS、指定 IP、CNAME、非标准端口和代理。看板分别展示有效期、主机名匹配结果和证书链验证结果。支持搜索、筛选和自定义排序。

本次内网版本的改动和回滚说明见 [CHANGELOG.md](CHANGELOG.md)，原始审计基线见 [AUDIT.md](AUDIT.md)。

## 升级已有实例

1. 先确认原数据库路径。停止旧进程并备份整个数据目录，包括可能存在的 SQLite 日志。直接运行默认使用工作目录中的 `credmonitor.db`，Compose 默认使用 `./data/credmonitor.db`，两者彼此独立。
2. 保留原挂载路径，使用新版 Dockerfile 和 Compose 配置一起重新构建。旧配置中的 `user:` 和额外的 `--user` 会跳过自动初始化。不要用空目录覆盖旧挂载。
3. 选择下述一种启动方式。启动时自动补齐旧库的 port 和 proxy 列，并尝试建立唯一索引。历史重复项会全部保留并记录警告，清理重复配置后重启即可补建索引。
4. 首次升级需要重新登录。确认域名数量、排序、代理协议和证书结果。如已有账号却看到可注册的空实例，先停服核对数据库路径。
5. 自定义客户端需要适配下文的 CSRF 令牌。旧版的 `DEBUG` 开关已移除，默认使用 Waitress。

## 启动

### 本地 Python 3.11 或 3.12

建议新建独立环境，避免旧版 pyOpenSSL 的版本限制。以下命令适用于 Linux 和 macOS。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.lock
.venv/bin/python app.py
```

本地启动直接读取进程环境变量。如果要限制为本机访问，可在启动命令前设置 `HOST=127.0.0.1`。其他 WSGI 服务可调用 `app:create_app()` 工厂，后台定时任务由 `python app.py` 入口负责。

### Docker Compose

使用 Docker Compose v2。新部署先创建持久化目录。已有实例应保留原来的 .env 和目录。

```bash
mkdir -p data
test -e .env || cp .env.example .env
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

Compose 使用 `./data:/data`，如果宿主目录不存在会拒绝启动。容器的回环地址指向容器本身。使用宿主机代理时，应填写容器可以访问的代理地址。

### 修复旧数据卷的启动权限

如果日志显示 `PermissionError: [Errno 13] Permission denied: '/data/credmonitor.db.secret'`，应检查挂载目录本身的访问权限，SQLite 写入日志也需要目录可写。先确认当前挂载路径和数据备份，再在包含新版 Dockerfile 的仓库中执行以下命令。

```bash
docker compose config --quiet
docker compose up -d --build --force-recreate credmonitor
docker compose logs --tail=50 credmonitor
```

- 标准镜像在启动时短暂使用 root 处理默认数据路径，随后清空附加组并切换到非 root UID/GID，再执行应用。服务运行身份可通过 `docker compose exec credmonitor grep -E '^(Uid|Gid|CapEff):' /proc/1/status` 查看。
- 只应把 CredMonitor 专用目录挂载到 `/data`。初始化会按需修改宿主机挂载目录本身、`credmonitor.db`、SQLite 的 `-wal`、`-shm`、`-journal` 和在用的 `.secret` 的属主及权限。它不会递归处理目录，也不会替换已有密钥。已有密钥权限会限制为 0600。不要把其他应用的数据根目录或共享目录挂到这里。
- 如果运行环境要求容器从启动起就使用非 root 身份，可保留 `--user UID:GID`，提前让该用户有权进入、读写目录和读写数据库及其日志，并能读取密钥。自定义数据库路径也需要自行准备权限。NFS、NAS、只读挂载、SELinux 或禁止变更属主的存储需要在宿主端配置相应的可写权限。
- 遇到权限错误时不要删除数据库和密钥。仅配置 `SECRET_KEY` 无法解决数据库目录本身不可访问的问题。

浏览器打开 [本地看板](http://localhost:5000)。首次注册仍由第一个成功注册的用户获得管理员权限。初始化期间应仅允许本人访问。现有用户和角色授权规则保持不变。普通账号可以查看检查结果，只有管理员可以修改配置。

## 监控行为

- 看板打开时立即检查，上一轮返回后 60 秒再刷新。未完成的批次在 5 秒后继续获取。默认关闭独立定时检查，设置 `BACKGROUND_CHECKS=true` 后，关闭浏览器也可在服务进程内定时检查。结果只保存在内存中，不包含历史归档或外部告警。
- 单进程内相同配置复用正在进行的任务和 45 秒内的结果，包括手动刷新。每批最多等待 15 秒，未完成项显示“待检查”。多进程部署时缓存、并发限制和限流按进程独立计算。
- 日期正常、主机名匹配且链验证通过，才显示“正常”。有效期不足 30 天显示“即将过期”。名称不符或链验证失败时可查看独立的日期状态。验证失败时会向同一个已选地址再次握手，仅采集证书详情，结果仍标记为验证失败。自签名证书如需被信任，请提供相应 CA。
- 检查结果使用服务器 UTC 时间，日期在浏览器按本地时区展示。整批请求失败或 95 秒没有成功更新时，旧卡片标记为“数据过期”。会话失效时清除卡片并提示重新登录。
- 自定义拖拽需要清空搜索、全选状态并选择“自定义”排序。相同域名、解析方式、目标和端口视为重复，代理不参与判重。DNS 模式忽略目标字段。

## 配置

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DATABASE_PATH` | `credmonitor.db` | Compose 内固定为 `/data/credmonitor.db` |
| `HOST` / `PORT` | `0.0.0.0` / `5000` | 本地监听地址和端口。Compose 用 `BIND_ADDRESS` 和 `PORT` 控制宿主机映射 |
| `APP_UID` / `APP_GID` | 自动 | 镜像和 Compose 均默认沿用专用目录的非零 UID/GID，各自为 0 时回退到 10001。显式指定时使用非零数字 |
| `SECRET_KEY` | 自动生成 | 默认在数据库旁生成权限为 0600 的 `<数据库名>.secret` 文件。多实例应注入同一高强度随机密钥。避免提交密钥和数据库 |
| `COOKIE_SECURE` | `false` | 仅在浏览器通过 HTTPS 访问时设为 true |
| `CA_BUNDLE` | 空 | 额外信任的 CA 证书 PEM 路径，保留系统信任库。Compose 可将 CA 证书放在 `./data/internal-ca.pem`，设置为 `/data/internal-ca.pem`，不要放私钥 |
| `CHECK_WORKERS` | `6` | 单进程同时检查的目标数，范围 1–32 |
| `BACKGROUND_CHECKS` | `false` | 启用进程内定时检查 |
| `ALLOWED_NETWORKS` | 空 | 默认允许公网、RFC 1918、100.64.0.0/10 和 IPv6 ULA。指定后仅允许列出的 CIDR |
| `PROXY_NETWORKS` | 空 | 默认允许上述地址以及本机回环代理。指定后仅允许列出的 CIDR |
| `ALLOWED_PORTS` | 空 | 默认允许 1–65535。可设为 `443,8443` 等目标端口列表 |

网段用逗号分隔，例如 `10.0.0.0/8,192.168.0.0/16`。白名单会替换默认范围，访问公网证书时也会受限制。目标和代理均在连接前解析，所有候选地址须通过范围检查。单播回环目标默认不允许，确有需要时在目标网段中显式加入 `127.0.0.1/32` 或 `::1/128` 以及其他需要的网段。

代理支持 `socks5://host:port`、`socks4://host:port`、`http://host:port`。缺少协议按 SOCKS5 处理，缺少端口按 1080 处理。代理模式使用本机解析和 IPv4，直连可使用 IPv6。为保证最终连接地址符合策略，旧的 socks5h、socks4a、https 代理和带凭据的代理地址将提示配置错误，不会静默直连。确认代理实际支持的协议及 DNS 可达性后再调整。

## API 与 CSRF

客户端需保留同一会话的 Cookie。先请求 `GET /api/csrf` 获取 `csrf_token`，登录或注册使用表单字段 `username`、`password`、`csrf_token`。登录成功后重新获取令牌，后续 POST、DELETE 请求通过 `X-CSRFToken` 发送。退出使用 `POST /logout`。

| 方法和路径 | 功能 |
|---|---|
| `GET /api/domains` | 有序配置列表，初始状态 unknown |
| `POST /api/domains` | 添加配置，可用字段为 domain_name、target_type、target_value、port、proxy |
| `DELETE /api/domains/<id>` | 删除配置 |
| `POST /api/domains/reorder` | 提交包含完整且无重复 ID 的 JSON，如 `{"order":[3,1,2]}` |
| `POST /api/domains/<id>/check` | 单个证书结果和配置 |
| `POST /api/domains/check-all` | 以 results 返回有序全量配置和检查结果 |
| `POST /api/users` | 管理员添加账号。is_admin 请使用 JSON 布尔值 |

`success` 表示是否读到证书信息。请同时检查 `status`、`date_status`、`hostname_valid`、`chain_valid` 和 `checked_at`。未登录访问受保护接口返回 JSON 401。表单或令牌错误通常返回 400，请求过于频繁返回 429。

## 审计和回归

开发环境需安装 Node.js、Python 测试依赖和 Chromium。下面命令接续本地安装步骤。

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m playwright install chromium
.venv/bin/python scripts/audit.py
```

`python scripts/audit.py --fix` 可应用 Ruff 安全修复和格式化，随后运行同一套检查。功能问题应先补回归用例，修复后重跑直至全部通过。检查失败会返回非零退出码。数据库和证书测试使用临时数据，浏览器访问本机测试进程，依赖审计需要访问公开公告库。可用 `CHROMIUM_EXECUTABLE` 指向已安装的 Chromium。

变更运行依赖时修改 `requirements.txt`，按 `requirements.lock` 开头的 uv 命令重新生成锁文件，在干净环境中安装并复测。主分支和面向主分支的 PR 会执行双版本检查、镜像构建和启动测试。只有推送到 main 且检查成功时才发布 GHCR 的 `sha-<提交完整哈希>` 和 `latest` 镜像标签。

## 许可证

MIT License
