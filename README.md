# CDT-Management (Go Edition)

基于 Go 语言全面重写的阿里云 CDT / 抢占式 ECS 实例自动化控制台：**单机保活 + 多机联合换班 + 多机流量均衡 + Cloudflare DDNS + 多渠道通知**。

本项目为 [BeacherZ/cdt-management](https://github.com/BeacherZ/cdt-management) 的 Go 重写版本，100% 保留原版经典绿与蓝色毛玻璃双皮肤 Web 前端体验及全部业务边界规则，同时编译为**零外部运行时依赖、免 CGO 的单静态二进制**，专为 Docker Compose 轻量自托管设计。

---

## 核心特性与 Go 重写优势

- **单静态二进制 & ~20MB 极小镜像**：`CGO_ENABLED=0` 纯 Go 编译，内置 `classic` / `glass` 双套前端静态资源与全量 `time/tzdata` 时区数据，`linux/amd64` 与 `linux/arm64` 原生秒级交叉编译。
- **超低资源占用**：常驻内存约 `15–25 MB`，支持 NAS、树莓派、软路由与小内存 VPS 长期稳定运行。
- **全新规范化 SQLite 存储**：基于 `modernc.org/sqlite` 构建「1 写池串行 + N 读池并发」架构，开启 `WAL` 与 `FOREIGN KEY ... ON DELETE CASCADE`，彻底清理旧版演进遗留的魔术标记与历史补丁列。
- **完整业务能力闭环与增强防线**：
  - **AK 多地域一键扫描导入 & 凭据复用**：支持阿里云中国站 / 国际站 18 个常用地域并发扫描 ECS 实例批量导入，新增实例可直接复用已有加密 AK/SK。
  - **流量消耗曲线、实时流速与耗尽预测**：内置 24 小时 / 7 天 / 30 天 SVG 流量趋势图、GB/h 实时消耗流速、预计触达限流阈值剩余时间（ETA）及小时级突发流速告警。
  - **抢占式回收预告零中断提前换班**：巡检自动监听阿里云 `InstancePreempted` / `Recycling` 系统回收事件，在物理断网前提前拉起备机并切换解析。
  - **业务端口真实健康探活（防 SSRF）**：支持绑定实例自身公网 IP 的 TCP / HTTP 端口探活，连续 3 次探活失败自动触发换班组 / 均衡组容灾交接。
  - **IPv4 / IPv6 双栈 DDNS**：支持 Cloudflare `A`、`AAAA` 及 `DUAL`（双栈 A+AAAA）显式多域名绑定，云端缺记录时自动创建并实查校验。
  - **账户余额预警与单机月账单硬熔断**：同 AK 余额查询并发合并去重，支持人民币 / 美元低余额告警及单机/全局月度账单上限自动停机或编组交接。
  - **一键口令加密全量备份与热恢复**：基于 `SQLite VACUUM INTO` 在线快照 + `master.key` 打包，经 `PBKDF2-SHA256 (260k) + AES-256-GCM` 密封导出 `.cdtbackup`，支持隔离完整性校验与免重启原子热恢复。
  - **SSE 实时事件流 & 高性能 HTTP 栈**：内置 `/api/v1/events/stream` 毫秒级前端状态推送、页面不可见自动暂停轮询、静态资源 `immutable` 强缓存、透明 Gzip 压缩与 `CDT_TRUSTED_PROXIES` 可信反代校验。
- **开箱即用容器化体验**：自动处理 `/data` 挂载目录 `PUID`/`PGID` 属主修复并降权至非 root（默认 `10001:10001`），内置 `cdt-management healthcheck` 探活子命令。

---

## 快速部署（Docker Compose）

每次提交推送到 `main` 分支后，GitHub Actions 会自动构建 `linux/amd64` 与 `linux/arm64` 多架构镜像并直接发布至 GHCR：
- 最新镜像：`ghcr.io/ceozero/cdt-management-go:latest`
- 按提交短哈希固定版本：`ghcr.io/ceozero/cdt-management-go:<7位提交短哈希>`

```yaml
services:
  cdt-management:
    image: ghcr.io/ceozero/cdt-management-go:latest
    container_name: cdt-management-go
    restart: unless-stopped
    init: true
    ports:
      - "8282:8080"
    environment:
      TZ: Asia/Shanghai
      CDT_DATA_DIR: /data
      # PUID: 1000
      # PGID: 1000
    volumes:
      - ./data:/data
    healthcheck:
      test: ["CMD", "/app/cdt-management", "healthcheck"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
```

拉取并启动服务：

```bash
docker compose pull && docker compose up -d
```

浏览器访问 `http://127.0.0.1:8282` 完成管理员初始化即可使用。本地 UI 联调可开启模拟模式（不调用真实阿里云与 Cloudflare 接口）：

```bash
CDT_DRY_RUN=1 CDT_MOCK_OP_DELAY=1 ./cdt-management
```

---

## 架构、规则与边界文档导航

在阅读或修改代码前，请先查阅 `docs/` 目录下的设计基线文档：

| 文档 | 内容摘要 |
| :--- | :--- |
| [AGENTS.md](./AGENTS.md) | 编码总纲、分层依赖红线、安全脱敏铁律与开发工作流 |
| [docs/01-architecture.md](./docs/01-architecture.md) | 总体架构：进程并发模型、Go 技术选型、单二进制嵌入、容器降权设计 |
| [docs/02-boundaries-and-scope.md](./docs/02-boundaries-and-scope.md) | 重写边界：100% 兼容契约 vs 内部重构自由度 vs 明确废弃的历史包袱 |
| [docs/03-database-schema.md](./docs/03-database-schema.md) | 全新 SQLite 数据库方案：规范化 DDL、外键级联、读写连接池与迁移 |
| [docs/04-api-and-frontend-contract.md](./docs/04-api-and-frontend-contract.md) | HTTP API 与双皮肤契约：28 个端点规范、Session/CSRF/双桶限流 |
| [docs/05-domain-rules-and-invariants.md](./docs/05-domain-rules-and-invariants.md) | 核心业务规则与状态机不变量：保活/换班/均衡/DDNS/账单/事件 40+ 条铁律 |
| [docs/06-roadmap-and-testing.md](./docs/06-roadmap-and-testing.md) | 实施里程碑（M0–M6）与原版 24 套回归测试映射矩阵 |

---

## 开源许可

本项目采用 [MIT License](./LICENSE) 开源，致谢说明详见 [NOTICE.md](./NOTICE.md)。
