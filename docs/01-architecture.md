# 01 — 总体技术架构设计（Go Edition）

本文档定义 `cdt-management-go` 的运行时架构、并发模型、技术选型与容器化部署方案。

---

## 1. 设计目标

1. **单容器零外部依赖**：单一 Go 静态二进制内嵌 HTTP API、四通道后台调度器、SQLite 引擎、IANA 时区库以及 `classic` / `glass` 两套编译好的前端静态资源。
2. **极致轻量与秒级多架构构建**：全程 `CGO_ENABLED=0`，支持在无 QEMU 模拟下秒级交叉编译 `linux/amd64` 与 `linux/arm64` 镜像，最终运行镜像控制在 `~20MB` 级别，常驻内存 `~15–25MB`。
3. **100% 业务确定性与幂等安全**：对账流程完全幂等，所有跨重启去重状态（当前班次阶段、恢复确认、连续异常追踪、加速预算）均落盘 SQLite，容器随时重启不会导致重复开关机或重复轰炸通知。

---

## 2. 进程与并发模型

单进程内运行 1 个 `net/http` Server 与 **4 条职责正交的后台协程**（统一受根 `context.Context` 管控，收到 `SIGTERM` / `SIGINT` 时优雅收拢退出）：

```mermaid
flowchart TB
    subgraph Process["cdt-management 单进程"]
        HTTP["HTTP Server (net/http)\n- 管理 API (/api/v1/*)\n- 探活 (/api/health)\n- 双皮肤 SPA 注入托管"]
        L1["1. 日常对账协程 reconcileLoop\n对齐绝对时钟网格 (interval + offset)\n支持 wakeCh 立即唤醒"]
        L2["2. 换班加速协程 shiftAwaitLoop\n每 10s 推进有在途指令的换班组\n只查 ECS 状态，不查 CDT 流量"]
        L3["3. 均衡加速协程 balanceAwaitLoop\n每 10s 推进 starting/switching/settling 均衡组\n只查 ECS 状态，不查 CDT 流量"]
        L4["4. 事件确认协程 eventConfirmLoop\n每 5s 轮询 pending_status 异步事件\n到位后执行 DDNS verify 同步与通知收尾"]

        GLock["全局对账非阻塞锁 (reconcileMu.TryLock)"]
        GrpLocks["按组细粒度锁表 (shiftGroupMu[id] / balanceGroupMu[id])"]
    end

    HTTP -->|手动立即对账| GLock
    L1 --> GLock
    GLock --> GrpLocks
    L2 -->|TryLock 抢不到即跳过| GrpLocks
    L3 -->|TryLock 抢不到即跳过| GrpLocks
    HTTP -->|新建/切换/解散: 先关加速窗口再 Lock 排队| GrpLocks
```

### 2.1 四通道分工与锁纪律

| 通道 | 周期 | 并发锁策略 | 职责边界 |
| :--- | :--- | :--- | :--- |
| **日常巡检 (`reconcileLoop`)** | 严格对齐用户配置的 `reconcile_interval`（30–3600s）与 `reconcile_offset`（0–59s）绝对时钟网格 | 外层拿 `reconcileMu.TryLock()`；进入每个换班组/均衡组时拿该组 `TryLock()`（被加速轮或手动操作占用则仅跳过该组） | 1) 单机保活与闲散机超限巡检；2) 换班组状态+流量对账；3) 均衡组当班巡检与评估点全员刷新；4) 每日汇总报告；5) DNS 差值巡检；6) BSS 账单/余额 TTL 刷新；7) 每小时清理过期事件与吊销票据 |
| **换班加速 (`shiftAwaitLoop`)** | 默认 `10s`（`CDT_SHIFT_AWAIT_INTERVAL`） | 按组 `TryLock()`，抢不到立即跳过 | 仅扫描已登记在途指令窗口的换班组；**只查状态不查流量**（每满 2 个巡检周期补读一次流量防漏）；受三重刹车（单窗口 300s TTL、重复登记不续期、同班次累计 600s 预算）严格约束 |
| **均衡加速 (`balanceAwaitLoop`)** | 默认 `10s`（`CDT_BALANCE_AWAIT_INTERVAL`） | 按组 `TryLock()`，抢不到立即跳过 | 仅推进 `phase ∈ {starting, switching}` 或 `settle_json != ""`（即 `settling`）的均衡组；只读状态不查流量 |
| **事件确认 (`eventConfirmLoop`)** | 固定 `5s` | 独立推进 `events.pending_status != ''` 的单机异步事件 | 轮询手动开关机、单机保活拉起、保活出窗口停机、单机超限停机事件；确认到位后刷新实例快照、按需执行 `verify=true` 的 DDNS 同步并推送恢复通知 |

---

## 3. 核心技术选型

| 模块 | 选型方案 | 选型理由 |
| :--- | :--- | :--- |
| **Web 路由与中间件** | Go 1.24+ 标准库 `net/http` | 原生支持 `"POST /api/v1/servers/{server_id}/actions/{action}"` 方法与路径通配，零框架升级负担 |
| **SQLite 引擎** | `modernc.org/sqlite` | 成熟纯 Go 转译实现，保持 `CGO_ENABLED=0`；采用 **1 写连接池 (`MaxOpenConns=1`) + N 读连接池** 架构，配合 `WAL` 与 `busy_timeout=15000` 彻底避免锁库报错 |
| **阿里云 OpenAPI** | 自研轻量强类型 RPC 签名客户端 (`internal/provider/aliyun`) | 项目仅调用 6 个标准 RPC Action；自研精简客户端可避免引入数万行自动生成 SDK，并统一收口：**强制 `tcp4` IPv4 拨号**、BSS 国内站/国际站自动回退、错误五分类与敏感签名脱敏，同时通过统一 `Client` 接口零成本切换 `DryRunMock` |
| **Cloudflare DDNS** | 自研 HTTP v4 客户端 (`internal/provider/cloudflare`) | 支持 API Token 与 Global API Key 双认证、多域名跨 Zone 自动识别、3 次间隔 1s 瞬态重试与 `verify` 远端实查 |
| **多渠道通知** | `internal/provider/notify` (`net/http` + `x/net/proxy` + `crypto/tls` + `net/smtp`) | 原生支持 Telegram Bot HTML 消息及 `http://` / `https://` / `socks5://` / `socks5h://` 代理，支持 SMTP `465 SSL` 与 `587 STARTTLS`，支持自定义模板 Webhook |
| **安全与密码学** | 标准库 `crypto/aes` (`GCM`) + `crypto/hmac` + `golang.org/x/crypto/pbkdf2` | 32 字节随机 `master.key` 原子排他创建（`O_CREATE\|O_EXCL`, `0600`），PBKDF2-SHA256 260,000 轮哈希，无状态 HMAC-SHA256 会话票据 + SQLite 吊销黑名单 |
| **时区与前端内嵌** | `_ "time/tzdata"` + `embed.FS` | 彻底消除精简容器缺少 `/usr/share/zoneinfo` 导致排班错乱的隐患；单二进制直接携带两套前端构建产物 |

---

## 4. 容器启动、权限降权与健康检查设计

针对 Docker Compose 与 NAS（群晖 / 飞牛 / Unraid / NFS 挂载）场景，单二进制内置完整入口治理：

1. **权限修复与安全降权（Linux）**：
   - 若容器以 `uid == 0`（root）启动：读取环境变量 `PUID` / `PGID`（默认 `10001:10001`，非法值告警并回退默认值）。
   - 检查 `CDT_DATA_DIR`（默认 `/data`）及其直接子项属主；顶层属主不匹配时递归 `lchown`（不跟随符号链接），顶层已匹配时仅扫描第一层子目录修复遗漏；遇到只读挂载或 NFS `root_squash` 仅记录警告不中断启动。
   - 调用 Go Linux 全线程安全的 `syscall.Setgroups([]int{gid})` → `syscall.Setgid(gid)` → `syscall.Setuid(uid)` 永久放弃 root 权限，再执行数据目录可写性探测并拉起业务服务。
   - 若容器通过 `docker run --user 10001:10001` 以非 root 直接启动：自动跳过 `chown` 与降权步骤，直接做可写性检查。
2. **零外部依赖探活子命令**：
   - 执行 `/app/cdt-management healthcheck` 时，客户端向 `http://127.0.0.1:${CDT_LISTEN_PORT}/api/health` 发起 4 秒超时的 HTTP GET 请求，状态码为 `200` 则返回退出码 `0`，否则返回 `1`。容器镜像无需安装 `curl`、`wget` 或 `python`。
