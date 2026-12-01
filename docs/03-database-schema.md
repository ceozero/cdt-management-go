# 03 — 全新 SQLite 数据库架构设计

本文档定义 `cdt-management-go` 全新规范化设计的 SQLite 表结构、连接池策略与数据完整性约束。

---

## 1. 连接池与 PRAGMA 规范

使用纯 Go 驱动 `modernc.org/sqlite`（驱动注册名 `"sqlite"`），针对 SQLite 单写多读特性采用**读写双连接池隔离**：

- **写连接池 (`writeDB`)**：`SetMaxOpenConns(1)`、`SetMaxIdleConns(1)`。所有写事务与 `INSERT / UPDATE / DELETE` 在 Go 侧排队串行进入，从根源消除多线程抢写触发 `SQLITE_BUSY`。
- **读连接池 (`readDB`)**：`SetMaxOpenConns(max(4, runtime.NumCPU()))`，供 `/api/v1/overview` 等高频读取并发执行，与写事务通过 WAL 无锁并行。
- **连接初始化 PRAGMA（每个连接必带）**：
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA busy_timeout = 15000;
  PRAGMA foreign_keys = ON;
  ```

---

## 2. 实体关系图（ER 概览）

```mermaid
erDiagram
    servers ||--o| keepalives : "1:0..1 单机保活 (CASCADE)"
    servers ||--o{ shift_members : "参与换班组 (CASCADE)"
    servers ||--o{ balance_members : "参与均衡组 (CASCADE)"
    servers ||--o{ traffic_samples : "流量采样 (CASCADE)"

    shift_groups ||--o{ shift_members : "包含成员 (CASCADE)"
    shift_groups ||--o{ shift_runs : "班次执行记录 (CASCADE)"

    balance_groups ||--o{ balance_members : "包含成员 (CASCADE)"
    balance_groups ||--|| balance_states : "实时运行态 (CASCADE)"

    dns_records }o--o| servers : "target_kind='server'"
    dns_records }o--o| shift_groups : "target_kind='group'"
    dns_records }o--o| balance_groups : "target_kind='balance'"
```

---

## 3. 完整表结构定义（`001_init.sql`）

```sql
-- 1. 数据库迁移版本记录
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  INTEGER NOT NULL
);

-- 2. 系统与渠道配置键值表（敏感键的值固定以 v1:<AES-GCM> 密文存储）
CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL DEFAULT ''
);

-- 3. 已注销会话黑名单（仅存票据签名的 SHA-256 前 32 位十六进制摘要）
CREATE TABLE IF NOT EXISTS revoked_sessions (
    token_id    TEXT PRIMARY KEY,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions(expires_at);

-- 4. 阿里云账号与 ECS 实例主表
CREATE TABLE IF NOT EXISTS servers (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    label               TEXT    NOT NULL,
    access_key_id       TEXT    NOT NULL,
    access_key_secret   TEXT    NOT NULL,                       -- v1:<AES-GCM> 密文
    region_id           TEXT    NOT NULL,
    site                TEXT    NOT NULL DEFAULT 'china',       -- 'china' | 'international'
    instance_id         TEXT    NOT NULL,
    quota_gb            REAL    NOT NULL DEFAULT 200,
    threshold_gb        REAL    NOT NULL DEFAULT 180,
    remark              TEXT    NOT NULL DEFAULT '',
    stop_mode           TEXT    NOT NULL DEFAULT 'StopCharging',-- 用户偏好: 'StopCharging' | 'Stop'
    sort_order          INTEGER NOT NULL DEFAULT 0,
    created_at          INTEGER NOT NULL DEFAULT 0,

    -- 运行时状态与流量快照
    traffic_used        REAL,                                   -- NULL 表示尚未采集到有效读数
    traffic_cycle       TEXT    NOT NULL DEFAULT '',            -- 读数所属自然月 YYYY-MM（防跨月旧值误判）
    instance_status     TEXT    NOT NULL DEFAULT '',            -- Running / Stopped / Starting / Stopping / Pending
    stopped_mode        TEXT    NOT NULL DEFAULT '',            -- 阿里云真实回读: StopCharging / KeepCharging / Not-applicable
    public_ip           TEXT    NOT NULL DEFAULT '',
    traffic_checked_at  INTEGER NOT NULL DEFAULT 0,
    status_checked_at   INTEGER NOT NULL DEFAULT 0,

    -- BSS 费用与余额快照
    monthly_cost        REAL,
    balance_amount      REAL,
    billing_currency    TEXT    NOT NULL DEFAULT '',
    billing_cycle       TEXT    NOT NULL DEFAULT '',            -- YYYY-MM
    billing_updated_at  INTEGER NOT NULL DEFAULT 0,
    billing_error       TEXT    NOT NULL DEFAULT '',

    -- 连续状态巡检异常追踪（合并单条 running 事件）
    read_err_count      INTEGER NOT NULL DEFAULT 0,
    read_err_since      INTEGER NOT NULL DEFAULT 0,
    read_err_event_id   INTEGER NOT NULL DEFAULT 0,

    -- 连续费用查询异常追踪（合并单条 running 事件）
    billing_err_count    INTEGER NOT NULL DEFAULT 0,
    billing_err_since    INTEGER NOT NULL DEFAULT 0,
    billing_err_event_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_servers_sort ON servers(sort_order, id);

-- 5. 单机保活配置与运行状态表
CREATE TABLE IF NOT EXISTS keepalives (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id       INTEGER NOT NULL UNIQUE REFERENCES servers(id) ON DELETE CASCADE,
    enabled         INTEGER NOT NULL DEFAULT 1,
    start_time      TEXT    NOT NULL DEFAULT '',                -- HH:MM 或空串（全天）
    end_time        TEXT    NOT NULL DEFAULT '',                -- HH:MM 或空串（全天）
    start_day       INTEGER NOT NULL DEFAULT 0,                 -- 1..31 或 0（全月）
    end_day         INTEGER NOT NULL DEFAULT 0,                 -- 1..31 或 0（全月）
    in_rest         INTEGER NOT NULL DEFAULT 0,                 -- 1 = 已因离开窗口进入休止状态
    resume_pending  INTEGER NOT NULL DEFAULT 0,                 -- 1 = 修改窗口后首次恢复按静默窗口恢复处理
    retry_count     INTEGER NOT NULL DEFAULT 0,                 -- 当前中断周期已下发开机尝试次数
    created_at      INTEGER NOT NULL DEFAULT 0
);

-- 6. 联合换班组主表
CREATE TABLE IF NOT EXISTS shift_groups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failover_enabled  INTEGER NOT NULL DEFAULT 1,
    cycle             TEXT    NOT NULL DEFAULT 'day',           -- 'day' | 'month'
    anchor_at         INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL DEFAULT 0
);

-- 7. 联合换班组成员表
CREATE TABLE IF NOT EXISTS shift_members (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES shift_groups(id) ON DELETE CASCADE,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL DEFAULT 0,
    hours       REAL    NOT NULL DEFAULT 12,
    days        INTEGER NOT NULL DEFAULT 0,
    slot_name   TEXT    NOT NULL DEFAULT '',
    start_time  TEXT    NOT NULL DEFAULT '',                    -- 固定时刻表模式 HH:MM
    end_time    TEXT    NOT NULL DEFAULT '',                    -- 固定时刻表模式 HH:MM（午夜存 00:00）
    enabled     INTEGER NOT NULL DEFAULT 1,
    UNIQUE(group_id, position)
);
CREATE INDEX IF NOT EXISTS idx_shift_members_group ON shift_members(group_id, position);

-- 8. 联合换班班次运行状态表
CREATE TABLE IF NOT EXISTS shift_runs (
    group_id            INTEGER NOT NULL REFERENCES shift_groups(id) ON DELETE CASCADE,
    slot                TEXT    NOT NULL,                       -- 班次开始时间戳字符串
    phase               TEXT    NOT NULL DEFAULT 'pending',     -- pending|switching|settled|failover|manual|breaker|limit_stop|error
    stage               TEXT    NOT NULL DEFAULT '',            -- '' | 'starting_duty' | 'stopping_standby'
    event_id            INTEGER NOT NULL DEFAULT 0,
    duty_server_id      INTEGER NOT NULL DEFAULT 0,
    standby_ids_json    TEXT    NOT NULL DEFAULT '[]',          -- JSON int 数组
    failover            INTEGER NOT NULL DEFAULT 0,
    failover_reason     TEXT    NOT NULL DEFAULT '',            -- '' | 'traffic' | 'stall'
    failover_from       INTEGER NOT NULL DEFAULT 0,
    duty_day            TEXT    NOT NULL DEFAULT '',            -- 月排班按天代班生效日 YYYY-MM-DD
    manual              INTEGER NOT NULL DEFAULT 0,
    origin              TEXT    NOT NULL DEFAULT '',            -- '' | 'new_group'
    dns_before_json     TEXT    NOT NULL DEFAULT '{}',          -- 开班前域名 IP 快照 JSON {record: ip}
    ddns_wait_since     INTEGER NOT NULL DEFAULT 0,             -- 机器就绪但等待 DDNS 同步的起始时间戳
    attempts            INTEGER NOT NULL DEFAULT 0,
    started_at          INTEGER NOT NULL DEFAULT 0,
    updated_at          INTEGER NOT NULL DEFAULT 0,
    note                TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (group_id, slot)
);

-- 9. 流量均衡组主表
CREATE TABLE IF NOT EXISTS balance_groups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL,
    enabled           INTEGER NOT NULL DEFAULT 1,
    failover_enabled  INTEGER NOT NULL DEFAULT 1,
    interval_minutes  INTEGER NOT NULL DEFAULT 60,              -- 60 | 180 | 360 | 720 | 1440
    diff_gb           REAL    NOT NULL DEFAULT 10,
    min_duty_minutes  INTEGER NOT NULL DEFAULT 30,
    created_at        INTEGER NOT NULL DEFAULT 0
);

-- 10. 流量均衡组成员表
CREATE TABLE IF NOT EXISTS balance_members (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES balance_groups(id) ON DELETE CASCADE,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    position    INTEGER NOT NULL DEFAULT 0,
    off_action  TEXT    NOT NULL DEFAULT 'keep',                -- 'keep' | 'stop'
    enabled     INTEGER NOT NULL DEFAULT 1,
    UNIQUE(group_id, position)
);
CREATE INDEX IF NOT EXISTS idx_balance_members_group ON balance_members(group_id, position);

-- 11. 流量均衡组运行状态表
CREATE TABLE IF NOT EXISTS balance_states (
    group_id        INTEGER PRIMARY KEY REFERENCES balance_groups(id) ON DELETE CASCADE,
    duty_server_id  INTEGER NOT NULL DEFAULT 0,
    prev_duty_id    INTEGER NOT NULL DEFAULT 0,
    phase           TEXT    NOT NULL DEFAULT 'idle',            -- idle|starting|switching|exhausted|error (settling 由 settle_json 派生)
    stage           TEXT    NOT NULL DEFAULT '',
    slot_base_gb    REAL    NOT NULL DEFAULT 0,
    cycle_key       TEXT    NOT NULL DEFAULT '',                -- YYYY-MM 跨月重置键
    event_id        INTEGER NOT NULL DEFAULT 0,
    last_switch_at  INTEGER NOT NULL DEFAULT 0,
    next_eval_at    INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0,
    note            TEXT    NOT NULL DEFAULT '',
    settle_json     TEXT    NOT NULL DEFAULT '',                -- 待停机/到位成员跟踪 JSON
    updated_at      INTEGER NOT NULL DEFAULT 0
);

-- 12. DNS 记录显式绑定表（支持单目标挂载多条域名记录）
CREATE TABLE IF NOT EXISTS dns_records (
    record          TEXT    PRIMARY KEY,
    target_kind     TEXT    NOT NULL DEFAULT '',                -- '' | 'server' | 'group' | 'balance'
    target_id       INTEGER NOT NULL DEFAULT 0,
    last_ip         TEXT    NOT NULL DEFAULT '',
    last_status     TEXT    NOT NULL DEFAULT '',
    last_at         INTEGER NOT NULL DEFAULT 0,                 -- 仅在真实改写记录时刷新
    last_err_at     INTEGER NOT NULL DEFAULT 0,                 -- 失败冷却起始时间戳（120s 节流）
    updated_at      INTEGER NOT NULL DEFAULT 0,
    sort_order      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dns_target_lookup
    ON dns_records(target_kind, target_id) WHERE target_kind <> '';

-- 13. 动态事件时间线表
CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ts              INTEGER NOT NULL DEFAULT 0,
    level           TEXT    NOT NULL DEFAULT 'info',            -- 'info' | 'warning' | 'error'
    kind            TEXT    NOT NULL DEFAULT '',
    group_id        INTEGER NOT NULL DEFAULT 0,
    server_id       INTEGER NOT NULL DEFAULT 0,
    title           TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    status          TEXT    NOT NULL DEFAULT 'done',            -- 'running' | 'done' | 'error'
    progress_json   TEXT    NOT NULL DEFAULT '[]',              -- [{ts, text}]
    finished_at     INTEGER NOT NULL DEFAULT 0,
    pending_status  TEXT    NOT NULL DEFAULT '',                -- '' | 'Running' | 'Stopped'
    pending_kind    TEXT    NOT NULL DEFAULT '',                -- '' | 'manual' | 'keepalive' | 'keepalive_stop' | 'limit_stop'
    pending_ts      INTEGER NOT NULL DEFAULT 0                  -- 当前目标开始等待的时间戳（超时按此计算）
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_pending ON events(status) WHERE pending_status <> '';

-- 14. 通用去重与节流标记表（用于跨重启通知幂等去重、超限停机标记、启动重试时间戳等）
CREATE TABLE IF NOT EXISTS runtime_flags (
    key         TEXT    PRIMARY KEY,
    created_at  INTEGER NOT NULL DEFAULT 0,
    value       INTEGER NOT NULL DEFAULT 0
);

-- 15. 实例流量趋势采样表
CREATE TABLE IF NOT EXISTS traffic_samples (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL DEFAULT 0,
    used        REAL    NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_samples_server_ts ON traffic_samples(server_id, ts DESC);
```

---

## 4. 删除级联清理补充规则

虽然外键 `ON DELETE CASCADE` 会自动清理子表记录，但以下两类弱引用必须在仓储层事务内同步清理：

1. **删除服务器 (`DeleteServer(id)`)**：
   - 将 `dns_records` 中 `target_kind = 'server' AND target_id = id` 的记录解绑（置 `target_kind = ''`, `target_id = 0`）。
   - 将该服务器尚未收尾的 `events`（`server_id = id AND status = 'running'`）标记为 `error`（「服务器已被删除」）。
   - 清理 `runtime_flags` 中与该 `server_id` 相关的节流/去重键。
2. **解散换班组 / 均衡组 (`DissolveGroup(id)`)**：
   - 将 `dns_records` 中指向该组的记录自动解绑。
   - 将该组所有 `status = 'running'` 的换班/均衡事件收尾关闭，避免页面遗留永久转圈卡片。
   - **绝不向组内任何服务器下发启停指令**，成员实例保持当前运行状态回到闲散手动管理。
