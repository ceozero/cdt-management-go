# 06 — 实施路线图（M0–M6）与回归测试映射矩阵

本文档定义 `cdt-management-go` 从初始化到完整功能验收的里程碑拆分，以及与原项目 `scripts/test_*.py` 24 套回归测试的一一对应验收标准。

---

## 1. 分阶段实施路线图

| 阶段 | 里程碑名称 | 核心交付内容 | 验收标准 |
| :---: | :--- | :--- | :--- |
| **M0** | 仓库基座与规范落盘 | Git/GitHub 初始化、`AGENTS.md`、`docs/01~06`、CI 工作流、最小可编译入口 | `go test ./...` & GitHub 远端同步通过 |
| **M1** | 配置、安全与 SQLite 存储层 | `internal/config`、`internal/security`（AES-GCM / PBKDF2 / Session / 脱敏）、`internal/store`（15 张表迁移、读写双池、全量 CRUD 仓储） | 加密往返、并发读写、级联清理单测全绿 |
| **M2** | 外部适配层与 Dry-Run 模拟桩 | `internal/provider/aliyun`（ECS/CDT/BSS 签名客户端 + 强制 IPv4 + 国际站回退 + 内存 Mock）、`cloudflare`、`notify`（TG SOCKS5 / SMTP / Webhook）、`internal/messages` | 签名向量、BSS 回退、空流量保护、通知模板转义与脱敏单测全绿 |
| **M3** | 归属互斥、DNS 绑定与账单/保活引擎 | `owners`、`dns`、`billing`、`keepalive`（含跨天窗口、月日期截断、无限重试里程碑、闲散机超限停机） | 对齐 `test_owners`、`test_dns`、`test_billing_timeline`、`test_keepalive_*` |
| **M4** | 联合换班、流量均衡与四路调度器 | `shift`（三模式排班、10s 加速三重刹车、故障转移/熔断/手动换班/日报）、`balance`（最少流量选机、防抖、`settling` 收尾）、`scheduler`（网格秒位对齐 + 5s 事件确认器） | 对齐 `test_shift_*`、`test_balance`、`test_month_*`、`test_stall_failover`、`test_scheduler_tick` |
| **M5** | 全量 HTTP API 与双皮肤前端集成 | `internal/server` 全部路由、鉴权 Fail-Closed、双提交 CSRF、双桶限流；编译 `web/` 与 `web-glass/` 内嵌进 `internal/webui` | 前后端联调全接口跑通，双皮肤与明暗主题切换正常 |
| **M6** | 容器降权、代码审查与浏览器端到端验收 | Linux `PUID/PGID` 降权与可写探测、内置 `healthcheck`、全量代码审查修复、本地启动服务通过内置浏览器完整走查功能 | `go vet` / `go test -race` 零警告，浏览器实测初始化 → 建实例 → 保活/换班/均衡/DNS/设置全链路通过 |

---

## 2. 原版 24 套回归测试映射矩阵

Go 测试套件必须覆盖原版全部 24 个回归测试脚本锁死的业务不变量：

| 原版测试脚本 | 锁死的核心不变量 | Go 目标测试归属包 |
| :--- | :--- | :--- |
| `test_auth_guard.py` | `revoked_sessions` 查询异常时必须 Fail-Closed 返回 `401` | `internal/server` |
| `test_security_hardening.py` | 保活原子 Upsert、手动开关机防重幂等、凭据掩码与加密 | `internal/security`, `internal/server` |
| `test_entrypoint.py` | `PUID/PGID` 解析容错、浅层/深层 `chown`、`root_squash` 容忍与降权顺序 | `internal/entrypoint` |
| `test_scheduler_tick.py` | `_next_tick` 严格对齐 `interval + offset` 秒位网格，不因执行耗时漂移 | `internal/scheduler` |
| `test_owners.py` | 保活 / 换班 / 均衡三向入组互斥，编辑本组自身成员放行 | `internal/engine` |
| `test_traffic_pool.py` | 内地 20G / 非内地（含香港可用区）200G 默认池配额，手改配额改地域不覆盖 | `internal/provider/aliyun`, `internal/store` |
| `test_traffic_guard.py` | `ListCdtInternetTraffic` 明细为空时不覆盖当月已有正读数 | `internal/provider/aliyun`, `internal/engine` |
| `test_dns.py` | 显式绑定、多域名挂单目标、稳定态零请求、关键节点 `verify=true` | `internal/engine` |
| `test_ddns_resilience.py` | 换班 DDNS 失败最多等 `180s` 照常结算；单记录失败 `120s` 冷却 | `internal/engine` |
| `test_notify.py` | Webhook JSON 模板转义、SMTP 发信人兜底、异常消息 Token 脱敏 | `internal/provider/notify` |
| `test_messages.py` | `ev(结论, 对象)` 标题规范、状态后缀、各类通知卡片排版一致性 | `internal/messages` |
| `test_billing_timeline.py` | 连续费用异常合并单条 `running` 事件、里程碑追加、恢复收尾 | `internal/engine` |
| `test_read_error_timeline.py` | 巡检读失败单事件合并、连错 3 次升 `error`、换班超时锚点计算 | `internal/engine` |
| `test_confirm_polling.py` | 5s 确认器异常脱敏与相邻去重、保活恢复收尾附带总重试次数 | `internal/scheduler` |
| `test_event_flow.py` | 事件进度严格遵循「下发指令 → 已确认 → DDNS → 已推送通知」顺序 | `internal/scheduler`, `internal/engine` |
| `test_settle_events.py` | 关闭通知开关时，换班/均衡 `running` 事件依然正常写摘要并 `done` 收尾 | `internal/engine` |
| `test_keepalive_window.py` | 跨午夜时段与月日期交集、出窗口主动停机、入窗口静默拉起不报抢占 | `internal/engine` |
| `test_keepalive_retry.py` | 每分钟重试拉起、跨天单事件合并、指定次数写里程碑 | `internal/engine` |
| `test_keepalive_limit.py` | 保活机与闲散机流量超阈值自动停机并打去重标记 | `internal/engine` |
| `test_group_state.py` | 换班组徽章按实例实时状态 + 覆盖来源（`failover`/`manual`）计算 | `internal/server`, `internal/engine` |
| `test_group_lifecycle.py` | 新建换班组立即按排班表校正启停与 DDNS；解散组只删配置不动机器 | `internal/engine` |
| `test_group_guard.py` | 停用换班组收尾事件且不压制其他流程；缺数据时保守维持不停机 | `internal/engine` |
| `test_shift_flow.py` | 单轮换班只产一条事件；先开当班确认 Running 再停待机确认 Stopped | `internal/engine` |
| `test_shift_accel.py` | 10s 加速只读状态不查流量、三重刹车（300s TTL / 不续期 / 600s 预算） | `internal/engine` |
| `test_stall_failover.py` | 冷启动宽限保护、起不来满次数与时长触发 `stall` 故障转移 | `internal/engine` |
| `test_month_cycle.py` | 按月排班 1 号铺开、末位成员自动伸缩覆盖 28/29/30/31 天 | `internal/engine` |
| `test_month_day_failover.py` | 按月排班发生 `stall` 代班后，次日 `00:00` 自动清除代班重拉原当班 | `internal/engine` |
| `test_manual_consistency.py` | 手动换班、手动开关机与后台加速通道的锁互斥与状态一致性 | `internal/engine` |
| `test_balance.py` | 最少流量选机、差值与最短当班防抖、Running→DNS→停旧机→`settling` 闭环 | `internal/engine` |
