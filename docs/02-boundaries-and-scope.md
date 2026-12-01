# 02 — 重写边界、兼容承诺与取舍清单

本文档明确划定 `cdt-management-go` 与上游 Python 版 [BeacherZ/cdt-management](https://github.com/BeacherZ/cdt-management) 之间的**硬兼容边界**、**内部重构自由度**与**明确废弃的历史包袱（Non-Goals）**。

---

## 1. 必须 100% 保持兼容的硬边界（不可破坏）

以下部分属于前端运行与用户运维心智的直接契约，Go 版必须做到逐字段、逐状态码兼容：

1. **双皮肤前端源码与托管行为**：
   - 原样复用 `web/`（经典绿皮肤，输出至嵌入目录根）与 `web-glass/`（蓝色毛玻璃皮肤，`base=/glass/`，输出至嵌入目录 `glass/`）。
   - 静态资源路由挂载：`/assets/*` 与 `/glass/assets/*`。
   - SPA 回退路由：所有非 `/api/*` 请求，若命中合法静态文件（严格校验路径防目录穿越）则直接返回文件；否则按数据库 `skin` 设置选择 `index.html` 或 `glass/index.html`，并在 `<head>` 后立即注入：
     ```html
     <script>window.__BOOT_THEME__="system";window.__BOOT_SKIN__="classic";</script>
     ```
   - 未命中的 `/api/*` 路径统一返回 HTTP `404` 及 JSON `{"error":{"code":"not_found","message":"接口不存在"}}`。
2. **28 个 HTTP API 端点契约**：
   - 路由路径、HTTP Method、Query 参数、JSON 请求体与响应体字段名、数值精度及 `null` / `[]` / `""` 语义严格对齐 `web/src/types.ts`（详见 `docs/04-api-and-frontend-contract.md`）。
   - 实例归属类型字符串：换班组在 API 与 DNS 绑定中固定使用 `"group"`（而非 `"shift"`），与 `keepalive`、`balance` 共同构成前端 `Managed.kind` 枚举。
3. **Cookie、CSRF 与会话安全语义**：
   - 会话 Cookie 名固定为 `cdt_mgmt_session`（`HttpOnly=true`, `SameSite=Lax`, `Path=/`, `MaxAge=1209600` 即 14 天）。
   - CSRF Cookie 名固定为 `cdt_mgmt_csrf`（`HttpOnly=false`, `SameSite=Lax`, `Path=/`），所有非 `GET`/`HEAD`/`OPTIONS` 的受保护写接口强制要求请求头 `X-CDT-CSRF` 与 Cookie 值完全一致，否则返回 `403`。
4. **环境变量与 Docker Compose 部署约定**：
   - 完整保留全部 `CDT_*` 环境变量（见下表）及容器 `TZ`、`PUID`、`PGID` 约定，默认监听 `0.0.0.0:8080`，默认数据目录 `/data`（本地开发默认 `./data`）。
5. **业务状态机、防误操作保护与中文通知/事件文案规范**：
   - 40+ 条线上验证过的防呆规则（详见 `docs/05-domain-rules-and-invariants.md`）以及事件标题 `结论（对象）`、概览 ` / ` 分隔符、多渠道通知卡片排版保持一致。

### 环境变量全集与安全钳制表

| 环境变量 | 默认值 | 安全上下界钳制规则 | 说明 |
| :--- | :--- | :--- | :--- |
| `CDT_DATA_DIR` | `./data` (容器 `/data`) | 必填目录路径 | 存放 SQLite 库、`master.key` 与日志 |
| `CDT_LISTEN_HOST` | `0.0.0.0` | IP / 主机名 | HTTP 监听地址 |
| `CDT_LISTEN_PORT` | `8080` | `1..65535` | HTTP 监听端口 |
| `CDT_ADMIN_USERNAME` | `""` | 配合密码使用，长度 `>= 3` | 首次启动无人值守自动建管理员 |
| `CDT_ADMIN_PASSWORD` | `""` | 长度 `< 10` 时告警并忽略自动初始化 | 首次启动无人值守管理员密码 |
| `CDT_BRAND` | `CDT-Management` | 非空字符串 | 面板与通知品牌名称 |
| `CDT_REPO` | `ceozero/cdt-management-go` | `owner/repo` | 关于页检查更新的目标仓库 |
| `CDT_RECONCILE_INTERVAL` | `60` | `>= 30` 秒 | 默认日常对账周期下限，防打爆阿里云配额 |
| `CDT_HTTP_TIMEOUT` | `12` | `>= 2` 秒 | 单次外部 HTTP / OpenAPI 超时秒数 |
| `CDT_EVENT_RETAIN_DAYS` | `14` | `>= 1` 天 | 历史事件与流量采样保留天数 |
| `CDT_SHIFT_TIMEOUT_MINUTES` | `10` | `>= 2` 分钟 | 换班未就绪超时告警阈值 |
| `CDT_DUTY_START_TRIES` | `3` | `>= 2` 次 | 当班掉线尝试拉起多少次后触发故障转移 |
| `CDT_DUTY_STALL_SECONDS` | `180` | `>= 60` 秒 | 当班起不来判死最小持续秒数 |
| `CDT_DUTY_START_GRACE` | `480` | `max(STALL, min(cfg, TIMEOUT*60-60))` | 实例已进入 `Starting/Pending` 的冷启动宽限 |
| `CDT_DUTY_START_RETRY_SECONDS` | `60` | `>= 30` 秒 | 加速窗口内同一实例两次下发开机的最小间隔 |
| `CDT_SHIFT_AWAIT_INTERVAL` | `10` | `>= 5` 秒 | 换班加速通道轮询间隔 |
| `CDT_SHIFT_AWAIT_TTL` | `300` | `>= 60` 秒 | 单次换班加速窗口最长持续秒数 |
| `CDT_SHIFT_AWAIT_BUDGET` | `600` | `>= 60` 秒 | 同一班次累计允许加速的总预算秒数 |
| `CDT_SHIFT_STOP_RETRY_SECONDS` | `60` | `>= 30` 秒 | 加速窗口内同一实例两次下发停机的最小间隔 |
| `CDT_BALANCE_AWAIT_INTERVAL` | `10` | `>= 5` 秒 | 流量均衡加速通道轮询间隔 |
| `CDT_DRY_RUN` | `0` | `"1"` 开启 | 开启后所有阿里云/Cloudflare 操作走内存状态机桩 |
| `CDT_MOCK_OP_DELAY` | `3` | `>= 0` 秒（支持小数） | Dry-Run 模式下开机/停机异步到位模拟延迟 |

---

## 2. 允许全新重构的内部边界

由于明确**不要求直接挂载原版 Python 遗留的旧版 `.db` 文件**，Go 版在内部实现上做如下彻底优化：

1. **全新规范化 SQLite 表设计（见 `docs/03-database-schema.md`）**：
   - 开启外键级联约束（`ON DELETE CASCADE`），删除服务器或组时自动清理成员、状态与采样，杜绝孤儿数据。
   - 把原版散落在 `flags` 表中靠字符串拼接维护的状态（如保活重试计数、休止窗口标记、读取异常连续计数、均衡器指令节流时间戳等）内聚为对应业务表的强类型列或结构化通知去重表。
   - 所有列表/映射型持久化字段（`standby_server_ids`、`dns_before`、`events.progress`、`balance_states.settle`）统一定义为标准 JSON 文本并由强类型 Go Struct 编解码。
2. **清晰的包职责拆分**：
   - 原版 `shift.py` 单文件超过 4000 行，同时混杂了排班纯算法、单机保活、闲散机超限停机、换班状态机、手动实例启停与每日报告。Go 版将其拆解为各自独立的领域子包（`schedule`、`keepalive`、`shift`、`report`），共享底层 `store` 与 `aliyun` 接口。

---

## 3. 明确废弃的历史包袱（Non-Goals）

以下逻辑在原版中仅用于兼容 `v1.0 ~ v1.3` 早期的旧库升级，Go 版**明确不再实现**：

1. **废弃 `db._migrate()` 中的旧列修补与坏配额自动覆盖 SQL**：采用标准的版本化 `schema_migrations` 机制管理未来演进。
2. **废弃 `dns.adopt_legacy()` 与 `shift_groups` 内嵌旧域名迁移**：`dns_records` 表是域名与绑定关系的唯一真相源（API 层仍通过关联查询组装 `ddns_record` 展示字段以兼容前端）。
3. **废弃单记录时代的 `ddns_record` 字符串兜底**：统一由 `dns_records` 表按 `sort_order, rowid` 维护多域名列表。
4. **废弃无 `v1:` 前缀的历史明文凭据兼容**：所有敏感凭据写入必加密、读取强制校验 `v1:` AEAD 格式（空字符串除外）。
5. **废弃 Windows Python CRT 文本模式写坏 33 字节 `master.key` 的修补函数**：Go 中统一使用二进制字节读写 `os.OpenFile(..., O_WRONLY|O_CREATE|O_EXCL, 0o600)`。
