# 04 — HTTP API 与双皮肤前端契约规范

本文档完整定义 Go 后端对外暴露的全部 **28 个 HTTP 接口**、统一异常信封、鉴权与安全中间件规则，确保前端 `web/` 与 `web-glass/` 零改动无缝运行。

---

## 1. 全局协议与安全中间件规则

### 1.1 错误响应信封
所有非 `2xx` API 响应统一返回 JSON 对象：

```json
{
  "error": {
    "code": "invalid_request",
    "message": "可读的中文错误提示（严禁泄露内部路径、Go 堆栈或明文凭据）"
  }
}
```

| HTTP 状态码 | 默认 `error.code` | 触发场景 |
| :--- | :--- | :--- |
| `400` | `invalid_request` | 参数格式非法、业务互斥冲突（如跨组抢实例/抢域名、时刻表未铺满 24h） |
| `401` | `unauthorized` | 未携带有效 `cdt_mgmt_session`、票据过期、`session_epoch` 不匹配、票据已吊销或黑名单查询异常 |
| `403` | `request_failed` | 写请求缺少或未匹配 `X-CDT-CSRF` 请求头 |
| `404` | `not_found` / `request_failed` | 未知 `/api/*` 路径（`not_found`）或目标资源不存在 |
| `409` | `request_failed` | 系统已初始化时重复调用 `/api/v1/setup` |
| `429` | `request_failed` | 登录失败触发双桶速率限制 |
| `500` | `internal_error` | 未预期服务端异常（固定返回 `"服务器内部错误，请查看日志"`） |
| `502` | `request_failed` | 手动刷新账单时余额与月账单双接口均失败 |

### 1.2 会话票据、吊销黑名单与双提交 CSRF
1. **票据签发 (`issueSession`)**：
   - Payload JSON：`{"u":"<username>","exp":<unix_sec>,"e":<session_epoch>}`（紧凑无空格序列化）。
   - Token 格式：`<RawURLBase64(payload)>.<RawURLBase64(HMAC_SHA256(masterKey, payload))>`。
   - 同时下发两枚 Cookie（`MaxAge=1209600` 即 14 天，`SameSite=Lax`, `Path=/`）：
     - `cdt_mgmt_session`：`HttpOnly=true`
     - `cdt_mgmt_csrf`：`HttpOnly=false`（24 字节随机 URL-safe token，供前端 JS 读取填入 `X-CDT-CSRF` 头）
2. **Fail-Closed 吊销校验**：
   - `token_id = hex(SHA256(signature_part))[:32]`。
   - 每次鉴权查询 `revoked_sessions` 表；若查询抛错（如库异常），**必须拒绝请求返回 `401`**。
   - 退出登录只将当前 `token_id` 写入 `revoked_sessions`，不影响其他终端登录；修改管理员用户名或密码时递增 `session_epoch`，使其他终端全部失效，并为当前浏览器当场续签新票据。
3. **双桶登录限流**：
   - 主桶（直连 Peer IP）：`300s` 滑动窗口内允许最多 `8` 次失败。
   - 副桶（请求头 `X-Forwarded-For` 首跳合法 IP，且不同于 Peer IP 时）：`300s` 窗口内允许最多 `8 × 8 = 64` 次失败（既防伪造 XFF 无限爆破，又防 Docker 网关同一出口正常用户被轻易连坐锁死）。
   - 登录成功后立即清空对应主副桶失败计数。

### 1.3 浮点数安全与敏感字段回显规则
- JSON 序列化前所有 GB 流量/配额数值必须经过有限值保护（`math.IsNaN` / `math.IsInf` 兜底为 `0`），防止单条脏数据引发整个 `/api/v1/overview` JSON 编码失败。
- 敏感字段绝不明文出库到响应：
  - `Server` 对象只带 `access_key_masked`（长度 `<=8` 全 `*`，否则 `前4 + ****** + 后4`）与 `secret_configured: bool`。
  - `Settings` 对象只带 `cf_token_configured`、`cf_key_configured`、`telegram.token_configured`、`email.password_configured`、`webhook.headers_configured`。

---

## 2. 完整 28 个 HTTP 端点清单

| # | Method & Path | 鉴权 / CSRF | 核心契约与特殊校验说明 |
| :- | :--- | :---: | :--- |
| 1 | `GET /api/health` | 公开 | 返回 `{"status":"ok","version":"..."}` |
| 2 | `GET /api/v1/system/init-status` | 公开 | 返回 `{initialized, brand, version, repo}` |
| 3 | `POST /api/v1/setup` | 公开（无 CSRF） | 仅 `initialized=0` 可调（否则 `409`）；`username >= 3`，`password >= 10`；写 `system` 初始化事件并签发登录 Cookie |
| 4 | `POST /api/v1/auth/login` | 公开（无 CSRF） | 双桶限流校验 → 验密 → 签发会话与 CSRF Cookie，返回 `{ok:true, username}` |
| 5 | `POST /api/v1/auth/logout` | 登录 + CSRF | 拉黑当前 `token_id` 并清除两枚 Cookie，返回 `{ok:true}` |
| 6 | `GET /api/v1/auth/me` | 仅登录 | 返回 `{username}` |
| 7 | `GET /api/v1/overview` | 仅登录 | 仪表盘聚合快照：服务端按配置时区统一计算 `now`、`now_ts`、`now_label` (`YYYY-MM-DD HH:MM`)、`today`、`month_days`，返回 `servers`、`keepalives`（含 `in_window`）、`groups`、`balances`、`dns`、`notifications`、最近 `20` 条 `events` |
| 8 | `POST /api/v1/reconcile` | 登录 + CSRF | 手动触发全量对账：若全局对账锁正忙返回 `{results:[], busy:true, dns:[]}`；否则依次跑换班/保活对账、均衡对账（异常独立捕获不阻断）、DNS 对账 |
| 9 | `GET /api/v1/servers` | 仅登录 | 返回 `{items: Server[]}`；实例卡片的 `dns_record` 包含本机直绑域名及所在换班组/均衡组**当前当班时**的域名（多域名以 `、` 连接） |
| 10 | `POST /api/v1/servers` | 登录 + CSRF | 新增或更新服务器（`id` 为空/0 新增，否则更新；编辑时 `access_key_secret` 留空表示不修改旧密文）；校验 `0 < threshold_gb <= quota_gb` |
| 11 | `POST /api/v1/servers/reorder` | 登录 + CSRF | 入参 `{ids: number[]}` 非空有序数组，按索引持久化 `sort_order` |
| 12 | `DELETE /api/v1/servers/{server_id}` | 登录 + CSRF | 级联删除服务器、解绑关联 DNS、收尾未完成事件 |
| 13 | `POST /api/v1/servers/{server_id}/refresh` | 登录 + CSRF | 实时查询单台 ECS 状态与 CDT 流量并落库采样，返回最新快照 |
| 14 | `POST /api/v1/servers/{server_id}/billing` | 登录 + CSRF | 强制刷新单台 BSS 余额与月账单；功能未开或实例不存在返 `400`；双接口均失败返 `502` |
| 15 | `POST /api/v1/servers/{server_id}/actions/{action}` | 登录 + CSRF | 手动开关机（`start` / `stop`）：若机器所在均衡组正在切换（`starting` / `switching`）则拦截；已被换班组/保活/均衡组托管时允许下发并在 `managed_note` 与事件详情中提示托管归属（前端按 `managed` 状态禁用对应按钮）；同目标状态已有 `running` 事件时幂等返回，不重复打阿里云 |
| 16 | `GET /api/v1/servers/{server_id}/samples` | 仅登录 | Query `hours`（钳制在 `1..720`，默认 `72`），返回流量采样点列表 |
| 17 | `GET /api/v1/keepalives` | 仅登录 | 返回 `{items: Keepalive[]}`，实时计算每项 `in_window` |
| 18 | `POST /api/v1/keepalives` | 登录 + CSRF | 添加单机保活：执行 `owners.EnsureFree` 互斥校验与窗口成对校验，原子 Upsert |
| 19 | `POST /api/v1/keepalives/{keepalive_id}` | 登录 + CSRF | 更新保活窗口与开关：**保留原有 `in_rest` 标记并置 `resume_pending=1`**，避免改完窗口首次拉起误推「疑被抢占」告警 |
| 20 | `POST /api/v1/keepalives/{keepalive_id}/toggle` | 登录 + CSRF | 入参 `{enabled: bool}` 快速启停保活任务 |
| 21 | `DELETE /api/v1/keepalives/{keepalive_id}` | 登录 + CSRF | 移除保活配置 |
| 22 | `GET /api/v1/groups` | 仅登录 | 返回 `{items: ShiftGroup[]}`（含实时徽章 `state` 与 `state_label`） |
| 23 | `POST /api/v1/groups` | 登录 + CSRF | 新增或保存换班组：`cycle != 'month'` 时校验时刻表（全填或全空，填则必须 0–24 点 1440 分钟无重叠无缝隙，`24:00` 归一化为 `00:00`）；校验实例归属互斥与 DNS 记录占用；新建组保存后立即触发 `BootstrapGroup` |
| 24 | `DELETE /api/v1/groups/{group_id}` | 登录 + CSRF | 解散换班组：先关加速窗口并拿组锁，删配置、解绑 DNS、收尾进行中事件，**不下发任何启停指令** |
| 25 | `POST /api/v1/groups/{group_id}/switch` | 登录 + CSRF | 手动立即换班：切往下一顺位可用成员 |
| 26 | `GET /api/v1/balances` | 仅登录 | 返回 `{items: BalanceGroup[]}` |
| 27 | `POST /api/v1/balances` | 登录 + CSRF | 新增或保存流量均衡组（校验评估周期 `60/180/360/720/1440`、差值阈值、最短当班、归属互斥与 DNS 绑定；新建组立即触发 `BootstrapGroup`） |
| 28 | `DELETE /api/v1/balances/{group_id}` | 登录 + CSRF | 解散流量均衡组（同换班组解散纪律，不动实例状态） |
| 29 | `POST /api/v1/balances/{group_id}/switch` | 登录 + CSRF | 手动立即均衡切换（跳过差值与冷却，切给可用最少流量成员） |
| 30 | `GET /api/v1/dns/options` | 仅登录 | Query `kind` & `target_id`：返回未绑定域名 + 当前目标自身已绑域名列表 |
| 31 | `GET /api/v1/dns` | 仅登录 | 返回完整 `DnsState` 快照（含每条记录的目标实时状态、`desired_ip` 与五态 `unbound\|idle\|pending\|synced\|error`） |
| 32 | `POST /api/v1/dns/reorder` | 登录 + CSRF | 入参 `{records: string[]}` 拖拽排序持久化 |
| 33 | `POST /api/v1/dns/records` | 登录 + CSRF | 新增登记域名（校验合法域名格式，同步更新设置与 `dns_records` 表并记事件） |
| 34 | `DELETE /api/v1/dns/records/{record}` | 登录 + CSRF | 删除登记域名并自动解除绑定，记录事件 |
| 35 | `POST /api/v1/dns/records/{record}/bind` | 登录 + CSRF | 显式绑定或解绑目标（`kind=""` 解绑；绑定后若 DDNS 已启用且目标有公网 IP 立即触发一次同步） |
| 36 | `POST /api/v1/dns/records/{record}/sync` | 登录 + CSRF | 单条记录强制同步（`force=true`） |
| 37 | `POST /api/v1/dns/sync` | 登录 + CSRF | 全部已绑定记录强制同步（`force=true`） |
| 38 | `GET /api/v1/settings` | 仅登录 | 获取全部设置回显（敏感项仅返 `*_configured`） |
| 39 | `POST /api/v1/settings` | 登录 + CSRF | 保存系统设置：校验范围（阈值 `50..100`、同步间隔 `30..3600`、偏移 `0..59`、账单间隔 `60..86400`、日报时间 `HH:MM`）；**仅统计值真正发生变化的字段**写入「配置已更新」事件；改用户名/密码时递增 `session_epoch` 并续签当前会话 |
| 40 | `POST /api/v1/settings/test/{channel}` | 登录 + CSRF | 支持 `ddns \| telegram \| email \| webhook`：基于当前表单草稿合并已保存密文进行连通性自检，错误消息经 `SafeError` 脱敏 |
| 41 | `GET /api/v1/events` | 仅登录 | Query `limit` (`1..500`, 默认 `100`)、`kind`、`level`，返回事件列表 |

> 注：以上按细粒度 Path + Method 展开共 41 个路由注册点（归属 7 大业务资源域），实现时需逐条对照核验。
