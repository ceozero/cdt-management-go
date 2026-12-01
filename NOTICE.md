# 致谢与来源说明

本项目（`cdt-management-go`）是 [**BeacherZ/cdt-management**](https://github.com/BeacherZ/cdt-management)（MIT License）的 Go 语言后端完整重写实现。

## 上游项目与复用范围

- **上游项目**：[BeacherZ/cdt-management](https://github.com/BeacherZ/cdt-management) — Copyright (c) 2026 BeacherZ（MIT）
- **直接复用部分**：
  - 双皮肤前端源码（`web/` 经典沉浸皮肤与 `web-glass/` 蓝色毛玻璃皮肤，React + TypeScript + Vite）
  - 完整的业务模型、对账状态机规则、通知与事件文案体系及 HTTP API 协议契约
- **Go 重写重构部分**：
  - 使用 Go 标准库 `net/http` + 纯 Go SQLite（`modernc.org/sqlite`，`CGO_ENABLED=0`）全面重写后端引擎、四通道调度器、阿里云 RPC 签名客户端、Cloudflare DDNS 客户端与通知分发器
  - 全新设计规范化 SQLite 表结构（启用外键级联约束与读写分离连接池）
  - 单静态二进制内嵌双皮肤前端构建产物与 IANA `tzdata` 时区库，容器镜像体积压缩至 ~20MB 级别

## 核心第三方依赖

| 依赖 | 用途 | 许可 |
| :--- | :--- | :--- |
| [modernc.org/sqlite](https://gitlab.com/cznic/sqlite) | 纯 Go 免 CGO SQLite 驱动 | BSD-3-Clause |
| [golang.org/x/crypto](https://cs.opensource.google/go/x/crypto) | PBKDF2-SHA256 密码哈希 | BSD-3-Clause |
| [golang.org/x/net](https://cs.opensource.google/go/x/net) | SOCKS5 代理与网络扩展 | BSD-3-Clause |
| [React](https://github.com/facebook/react) / [Vite](https://github.com/vitejs/vite) / [lucide-react](https://github.com/lucide-icons/lucide) | Web 控制台前端 | MIT / ISC |

## 外部云服务接口

- **阿里云 ECS**（`2014-05-26`）：`DescribeInstances` / `StartInstances` / `StopInstances`
- **阿里云 CDT**（`2021-08-13`）：`ListCdtInternetTraffic`
- **阿里云 BSS**（`2017-12-14`）：`QueryAccountBalance` / `DescribeInstanceBill`（支持中国站与国际站自动回退）
- **Cloudflare API v4**：`/zones`、`/zones/{zone_id}/dns_records`
