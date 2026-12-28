# CredMonitor 项目审计（优化前基线）

> 本文记录 `67198f6` 的审计结果，代码链接固定到该提交。本次修复、复测结果和保留事项见 [内网版变更记录](CHANGELOG.md)。

审计日期为 2026-12-28，基线为 `main` 分支的 `67198f6`。范围覆盖 Flask 应用、三个前端模板、SQLite 初始化逻辑、依赖、容器配置、发布工作流和 README。

**结论**　建议先完成下面的高优先级修复，再将服务开放给不受信任的网络或多个团队。即使部署在内网，也应立即处理证书字段渲染和状态展示。当前界面可能显示错误的“正常”提示，也可能漏掉需要处理的域名。

这里的优先级按影响、触发条件和修复顺序评估。表中的“实测”来自隔离环境，“代码审查”表示已确认实现方式，实际影响取决于运行条件。未对线上实例、实际监控目标或生产数据进行测试。

## 一、优先处理

### 1. 高 · 仪表板把外部证书内容当作 HTML 解析

- **证据**　[证书读取](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L123-L189)将对端的主题和签发者字段返回给前端。[首次渲染](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1279-L1358)和[刷新渲染](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1506-L1585)都把这些值插入 HTML 文本与 `title` 属性，再写入 `innerHTML`。域名、目标值、代理和[用户名](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1994-L2016)也有相同问题。
- **影响**　证书内容由被监控端提供，管理员无法完全控制。浏览器实测将模拟签发机构名中的字面量 `&amp;` 显示为 `&`，确认发生了 HTML 解析。存在 DOM 型跨站脚本风险，可能影响查看仪表板的管理员。测试只验证文本显示，没有执行外部脚本。
- **修复与验收**　两处卡片共用一个渲染函数，用 `textContent` 写文本，用 `element.title` 赋值，样式类由固定枚举映射。含引号、尖括号、与号的字段在首次加载、过滤、刷新时都应原样显示。参见 [OWASP 的 DOM 输出建议](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)。

### 2. 高 · 空库的首个管理员缺少部署者身份校验

- **证据**　[注册逻辑](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L266-L297)在用户表为空时直接创建管理员。临时库实测首个注册成功，第二次被拒绝。条件插入控制了首个账号的数量，但没有确认注册人身份。[Compose](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/docker-compose.yml#L8-L16) 配置为 `5000:5000`，按 [Docker 默认行为](https://docs.docker.com/engine/network/port-publishing/)会发布到宿主机的所有地址。实际可达性取决于防火墙和网络配置。
- **影响**　新建实例、挂载错误或恢复后出现空库时，最先完成注册的可达用户获得管理员权限。已有用户的正常数据库不满足这个条件。
- **修复与验收**　优先用本地管理命令初始化管理员，默认关闭网页注册。若保留初始化页面，应校验一次性、短期有效的部署凭证。初始化完成前限制端口可达范围。验证空库没有授权时不能创建账号，已有账号后不能重复初始化。

### 3. 高 · 用户角色类型错误可导致误授管理员权限

- **证据**　[新增用户](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L306-L330)直接按 Python 真值处理 `is_admin`。临时库实测管理员提交字符串 `"false"` 时接口返回 200，数据库写入 `is_admin=1`。此接口要求管理员权限，普通用户访问返回 403。
- **影响**　从表单、环境变量或批量脚本传入字符串时，预期的普通账号可能获得管理权限。另外，[管理权限校验](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L224-L232)只看登录时写入的会话。模拟数据库降权后，旧会话仍能提交排序。当前应用没有在线降权界面。
- **修复与验收**　省略角色时取普通用户，只接受 JSON 布尔值，其他类型返回 400 且不写库。敏感操作查询当前角色或核对会话版本，保证降权、停用后下一次请求生效。参见 [OWASP 权限校验建议](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)。

### 4. 高 · “正常”只能说明证书日期处于正常范围

- **证据**　[证书检查](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L123-L160)使用不验证信任链和主机名的 TLS 上下文，并按日期设置状态。用本机 `socketpair` 完成真实 TLS 1.3 握手，检查名为 `blue.example`，自签名证书的 SAN 和 CN 均为 `other.example`，结果为 `valid`、剩余 74 天。[前端](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1051-L1060)显示“正常”。
- **影响**　监控过期时间需要能读取异常证书，但当前状态容易让使用者误以为浏览器也会信任它。若业务明确只关心日期，可以先将文案改为“有效期正常 · 信任未检查”。
- **修复与验收**　分开返回日期、主机名匹配和信任链校验结果。使用[标准 TLS 客户端验证](https://docs.python.org/3.11/library/ssl.html#ssl.create_default_context)，允许配置内部 CA。验证失败时仍保留可读取的到期信息，明确标记验证失败或未验证。覆盖可信、自签名、名称不符、未生效和已过期证书。

### 5. 高 · 监控卡片会缺失，过期数据仍可显示为正常

| 隔离浏览器实测 | 代码原因 | 修复与验收 |
|---|---|---|
| 4 个目标中 1 个未生效，统计显示 1，筛选框已勾选，实际只出现 3 张卡片。 | [默认筛选状态](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1213-L1230)漏了 `invalid`，与[勾选状态](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1401)不一致。 | 从同一状态列表生成筛选器和统计。默认显示全部 4 张卡片。 |
| 仅显示 2 张卡片时拖拽，清除筛选并轮询后仍只有 2 张。数据库记录仍在。另测提交部分排序后，两个目标的排序值都为 1。 | [拖拽结束](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1825-L1844)用可见卡片覆盖全量数组。[排序接口](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L436-L457)接受部分 ID。 | 筛选时禁用拖拽，或将可见顺序合并回全量列表。服务端校验 ID 完整且唯一，事务更新，保存失败回滚界面。 |
| 模拟另一会话删除 1、新增 5，检查返回 2、3、4、5，页面仍保留 1、2、3、4。 | [轮询逻辑](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1661-L1679)只更新已存在的 ID，不处理增删。 | 同步完整配置或按版本重取列表。不要直接用缺少端口、代理和排序字段的检查结果覆盖配置。 |
| 模拟会话过期后收到登录页，原绿色卡片仍在，界面没有错误提示。 | [登录装饰器](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L215-L221)返回重定向，前端解析失败后只记录控制台日志。 | API 失效返回 JSON 401，页面停止轮询并提示重新登录。显示最后成功检查时间，超时、失败或数据陈旧时取消正常提示。 |

## 二、上线前的其他整改

| 优先级 | 发现与证据 | 建议 |
|---|---|---|
| 高，取决于网络隔离 | [探测地址与代理](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L73-L121)缺少部署级目标范围控制。只有管理员可以添加配置，已登录用户可触发既有目标的检查。未知代理协议会退回直连，`https` 与 `http` 共用 PySocks 的 HTTP CONNECT 实现，未对代理连接本身建立 TLS。 | 按业务明确允许的网段、端口和代理。内网证书监控可显式授权必要网段。连接前核对最终解析地址，保留原域名用于 SNI，代理端也执行出口限制。协议不支持时拒绝保存和执行。参见 [OWASP 出站请求防护](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)。 |
| 中 | [列表接口](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L335-L355)向普通用户返回完整代理配置，实测可见代理地址。[添加按钮和表单](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1430-L1449)对只读用户可见，[权限提示](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1895-L1902)又早于 `preventDefault()`。浏览器实测提交后发起 GET，域名和代理进入地址栏。没有新增记录。 | 普通用户只返回必要字段和是否启用代理的标志。隐藏管理表单，提交时先阻止默认行为，显式指定 POST。避免配置进入浏览器历史和访问日志。 |
| 中 | [批量检查](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L573-L587)同步串行执行。[每个打开的页面](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L2029-L2032)每分钟触发一次，前一轮未完成时仍可开始下一轮。模拟 4 个目标、2 次请求共调用 8 次检查。没有页面打开时，仓库内没有独立调度器。 | 若要求持续监控，用独立定时任务、受限并发和共享结果缓存。若只做看板，先合并相同检查、限制频率、设置整批时限，上轮结束后再安排下轮。 |
| 中 | [会话密钥](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L16-L19)在每次导入时随机生成。替换密钥后原会话请求返回 302，独立加载的工作进程之间也可能出现间歇失效。[Dockerfile](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/Dockerfile#L24-L25)启动 Flask 开发服务器。[初始化逻辑](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L590-L595)只在脚本启动时运行，空库通过 WSGI 导入后首次登录实测报 `no such table: users`。 | 先独立执行数据库迁移，明确记录失败原因，避免[吞掉所有迁移错误](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L60-L68)。从密钥管理服务或环境注入共享密钥，再切换到[生产 WSGI 服务](https://flask.palletsprojects.com/en/stable/deploying/)。容器使用具有数据目录权限的非 root 用户。 |
| 中 | [登录和注册](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L244-L303)未见应用层限流。关闭注册后，提交仍会计算一次密码哈希。退出使用 GET。未见 CSRF 令牌。实测登录 Cookie 含 HttpOnly，未显式设置 Secure 和 SameSite。 | 注册关闭时提前拒绝，保留原子插入判断。限制请求大小和登录注册速率。生产环境启用 HTTPS、Secure、合适的 SameSite 策略和 CSRF 防护，退出改为 POST。参见 [Flask 安全指南](https://flask.palletsprojects.com/en/stable/web-security/)。 |
| 中 | [新增域名](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/app.py#L374-L431)实测接受纯空白域名、未知解析方式，把越界端口静默改成 443。重复配置先查再插，缺少数据库唯一约束。 | 先规范化再验证，拒绝空值、非法类型、错误端口和不符合所选解析方式的目标。明确代理是否参与判重，清理历史重复项后建立与业务一致的唯一索引。 |
| 低 | 浏览器实测选择 IP 后取消，再打开 [DNS 添加表单](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1603-L1633)，隐藏输入框仍然必填。另有[签发公钥](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/templates/index.html#L1568-L1571)实际展示的是签发者 CN。 | 重置表单后重新执行字段切换逻辑，隐藏时禁用输入并清除无关值。将标签改为“签发者通用名”。 |

## 三、依赖核对与升级试验

[依赖清单](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/requirements.txt)中的 6 个直接依赖与本地环境一致。`pip check` 没有发现依赖冲突。按 [PyPI 版本接口](https://docs.pypi.org/api/json/)查询安全公告，排除撤回记录并按公告别名去重，5 个直接依赖合计匹配 **22 条公告**。这表示版本落在公告范围内，实际影响还取决于平台、启用的功能和部署方式。下表的版本链接指向本次核对的数据来源，公告数量可能随数据库更新而变化。

| 依赖 | 当前版本 | 匹配公告 | 临时环境试验版本 |
|---|---|---:|---|
| Flask | [3.0.0](https://pypi.org/pypi/Flask/3.0.0/json) | 1 | 3.1.3 |
| Werkzeug | [3.0.1](https://pypi.org/pypi/Werkzeug/3.0.1/json) | 7 | 3.1.9 |
| dnspython | [2.4.2](https://pypi.org/pypi/dnspython/2.4.2/json) | 3 | 2.9.2 |
| cryptography | [41.0.7](https://pypi.org/pypi/cryptography/41.0.7/json) | 9 | 51.0.1 |
| pyOpenSSL | [23.3.0](https://pypi.org/pypi/pyOpenSSL/23.3.0/json) | 2 | 移除，应用代码没有直接引用 |
| PySocks | [1.7.1](https://pypi.org/pypi/PySocks/1.7.1/json) | 0 | 1.7.1 |

**优先处理缓存与表单解析。** 当前版本登录后的 `GET /api/domains` 实测既没有 `Vary: Cookie`，也没有 `Cache-Control`。[Flask 公告](https://github.com/advisories/GHSA-68rp-wp8r-4726)描述了仅用 `in` 检查会话时的响应头问题。换用试验版本后出现 `Vary: Cookie`。建议敏感 API 另设 `Cache-Control: private, no-store`，避免共享缓存保留配置。未验证实际部署存在共享缓存或数据泄露。[Werkzeug 表单解析公告](https://github.com/advisories/GHSA-q34m-jh98-gwm2)也与登录、注册使用的表单处理有关。

**升级注意事项。** 本地包元数据显示 `pyOpenSSL 23.3.0` 要求 `cryptography<42`。应先确认没有额外集成依赖它，再移除或同步升级。临时环境中，候选组合能导入应用、验证旧版 Werkzeug 生成的测试密码哈希、执行账号和域名操作并完成本机 TLS 握手。前述应用逻辑问题仍然存在。试验使用 Python 3.12，正式变更前需在 Docker 的 Python 3.11 环境验证完整部署、代理和 DNS 流程。

## 四、回归检查与交付顺序

已有控制值得保留。审阅到的 SQL 值绑定均使用参数化查询，密码经 Werkzeug 哈希存储。临时库实测普通用户新增账号、新增域名、排序、删除均返回 403。同一域名仅大小写不同且端口相同会被拒绝，使用不同端口可以成功添加。

建议将以下检查纳入[镜像发布前的工作流](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/.github/workflows/docker-build.yml#L15-L43)。当前工作流在推送 main 后直接构建并发布，仓库中未见自动化测试。

1. **先控制权限和信息暴露。** 空库初始化必须授权，错误角色类型拒绝写库，降权立即生效，普通用户无法看到代理原文。检查所有动态文本在初次加载和异步更新时都按纯文本显示。
2. **再保证监控结果可信。** 对齐状态筛选与计数，区分日期和信任结果。覆盖筛选后排序、跨会话增删、会话过期、检查超时与恢复。异常和陈旧数据都应有明确提示。
3. **完成部署验证。** 固定依赖和共享密钥，验证空库启动、旧库迁移、多进程登录和重启。补齐 [README 提到但仓库缺少的环境变量示例](https://github.com/WuKrCoding/CredMonitor/blob/67198f60cf68071cbe73d18c1d603c80e41cbc79/README.md#L24-L28)，写明服务访问范围、初始化方式以及是否需要打开页面才能触发检查。

**验证范围**　使用 Python 3.12.3、Flask 测试客户端、临时 SQLite 库、进程内 TLS 连接和 Chromium 159。浏览器使用应用实际渲染的页面与拦截的测试响应。未读写现有 `credmonitor.db`，未连接业务目标。当前环境无 Docker 命令，容器和 CI 仅做静态审查。没有执行真实代理、生产网络、共享缓存或并发压力测试。
