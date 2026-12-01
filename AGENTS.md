# AGENTS.md — 编码总纲、规则与架构边界守则

本文件是 `cdt-management-go` 的最高工程准则。无论是人类开发者还是 AI Agent，新增或修改任何代码前必须遵守以下边界与不变量。详细规格请参阅 `docs/01` 至 `docs/06`。

---

## 1. 核心定位与兼容边界

1. **前端与 HTTP API 契约 100% 兼容**：
   - 前端直接复用原版 `web/`（classic 皮肤）与 `web-glass/`（glass 皮肤）源码构建内嵌，**严禁私自修改 REST API 路径、JSON 字段名、可空类型语义（`null` vs `0` vs `""`）或错误响应结构 `{"error":{"code":"...","message":"..."}}`**。
   - 双皮肤首屏防闪脚本 `<script>window.__BOOT_THEME__=...;window.__BOOT_SKIN__=...;</script>` 必须在服务端渲染 SPA 入口时动态注入 `<head>`。
2. **数据库结构全新规范化（无需兼容旧版 Python 数据库文件）**：
   - 本项目使用全新设计的规范化 SQLite Schema（见 `docs/03-database-schema.md`），启用 `PRAGMA foreign_keys = ON` 与级联删除。
   - **禁止**重新引入原版 Python 为兼容早期版本而留下的历史包袱（如 `flags` 魔术字符串键拼接、`dns.adopt_legacy`、单字段 `ddns_record` 兜底、明文凭据兼容等，详见 `docs/02-boundaries-and-scope.md`）。
3. **纯静态单二进制原则（`CGO_ENABLED=0`）**：
   - 严禁引入任何依赖 CGO 的第三方库（SQLite 固定使用 `modernc.org/sqlite`）。
   - 必须保持 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64|arm64 go build` 原生秒级交叉编译通过。
   - 必须在入口引入 `_ "time/tzdata"`，确保在 `scratch` / `distroless` / 精简容器内不依赖宿主机时区文件。

---

## 2. 包分层与依赖单向流

目录结构与允许的依赖方向严格自上而下，**严禁反向依赖或循环引用**：

```text
cmd/cdt-management          # 进程入口、CLI 子命令 (serve / healthcheck)、Linux PUID/PGID 降权
  └── internal/app          # 依赖装配与生命周期管理
        ├── internal/server     # net/http 路由、鉴权/CSRF/限流中间件、DTO 序列化、静态资源服务
        ├── internal/scheduler  # 四通道后台调度器（对齐网格巡检 / 换班加速 / 均衡加速 / 事件确认）
        └── internal/engine     # 核心业务状态机（owners / keepalive / shift / balance / dns / billing）
              ├── internal/store      # SQLite 读写连接池、迁移、类型化仓储（唯一允许写 SQL 的包）
              ├── internal/provider   # 外部客户端接口与 Dry-Run 内存桩（aliyun / cloudflare / notify）
              ├── internal/messages   # 事件标题/摘要/进度与多渠道通知排版纯函数
              ├── internal/security   # AES-256-GCM master.key、PBKDF2-SHA256、HMAC 会话票据、脱敏
              └── internal/config     # CDT_* 环境变量读取与上下界钳制
```

- **存储隔离铁律**：除 `internal/store` 外，其他包一律不得出现 `database/sql` 查询或裸 SQL 字符串。
- **时钟与外部 IO 可测试性铁律**：`engine` 与 `scheduler` 必须通过接口调用外部云服务（`aliyun.Client`、`cloudflare.Client`、`notify.Sender`）并支持注入虚拟时钟 `Clock`（默认 `RealClock`），保证所有时间窗口、跨月结算、10 秒加速预算、超时判死均可在毫秒级单元测试内确定性验证。

---

## 3. 安全与业务红线（绝不可违背）

1. **全链路凭据加密与脱敏**：
   - 数据库落盘的敏感字段（`servers.access_key_secret`、`ddns_cf_token`、`ddns_cf_key`、`notify_tg_token`、`notify_mail_password`、`notify_wh_headers`）必须经 `master.key` 执行 `AES-256-GCM` 加密（格式 `v1:<base64(nonce+ct+tag)>`）。
   - 接口回显敏感配置只准输出布尔值 `*_configured` 或掩码 `mask()`，**永不返回明文**。
   - 所有外部调用异常在写入 `events`、通知正文、API 错误响应或日志前，必须经过 `Redact()` 抹除 `AccessKeyId`、`Signature`、Telegram `/bot<token>/` 路径及已配置的敏感值。
2. **鉴权与会话安全**：
   - 注销黑名单 `revoked_sessions` 查询发生数据库错误时，**必须按未登录拒绝（Fail-Closed 返回 401）**，严禁静默放行。
   - 除 `GET` / `HEAD` / `OPTIONS` 及无需登录的初始化/登录端点外，所有写接口必须通过双提交 Cookie（`cdt_mgmt_csrf` == `X-CDT-CSRF`）校验。
   - 登录接口必须启用双桶滑动窗口限流（直连 Peer IP 5 分钟 8 次；合法 `X-Forwarded-For` 副桶 5 分钟 64 次）。
3. **防误停机与防烧穿账单核心铁律**（详见 `docs/05-domain-rules-and-invariants.md`）：
   - **空流量明细保护**：`ListCdtInternetTraffic` 返回成功但 `TrafficDetails` 为空时，若库内当月已有正读数，严禁按 `0.0 GB` 覆盖（否则已超限停机的机器会被重新拉起烧穿免费包）。
   - **缺数据保守维持**：巡检读不到实例状态或同伴流量全部 `unknown` 时，维持现状不动，严禁按全员超限熔断停机。
   - **真实停机模式回读**：下发停机按实例偏好 `stop_mode`（`StopCharging` 失败才允许 fallback 到 `Stop`），但事件与通知文案必须按阿里云真实回读的 `stopped_mode` 书写，防止 `KeepCharging` 规格照常扣费却谎报「已节省停机」。
   - **按组非阻塞互斥锁**：日常巡检、10 秒加速通道与用户手动操作必须共用按组锁；后台通道抢不到锁立即跳过本组，用户手动入口先关闭该组加速窗口再排队拿锁（解散换班组/均衡组只删配置，严禁向实例下发任何启停指令）。

---

## 4. 验证与提交流程

每次改动完成前必须在本机依次通过：

```bash
go vet ./...
go test -race ./...
CGO_ENABLED=0 go build ./cmd/cdt-management
```

禁止提交任何包含真实密钥、`data/` 目录、`*.db*` 或 `master.key` 的文件。
