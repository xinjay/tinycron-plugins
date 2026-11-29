# TinyCron 官方策展插件仓库（tinycron-plugins）

本仓库为 [TinyCron](https://github.com/xinjay/TinyCron) 的官方策展开源插件仓，采用 **方案 A（源码审计 + CI 统一多架构静态构建 + Ed25519 签名分发）** 与 **方案 3A（严格零特权安全红线）** 维护。

## 核心安全原则

1. **全源码透明可审计**：仅接受 Go + `tinycron-sdk` 开源源码 PR，绝不收录闭源预编译二进制包。
2. **严格零特权（3A 红线）**：所有收录插件均面向标准非 `root` 用户（`tinycron`）运行设计，仅执行用户态网络请求、API 调用或 `TC_DATA_DIR` 隔离目录状态读写；不收录需要 `root`、`sudo` 或操作宿主机特权路径的插件。
3. **双架构纯静态构建**：由 GitHub Actions 统一使用 `CGO_ENABLED=0` 交叉编译 `linux/amd64` 与 `linux/arm64` 纯静态二进制（兼容 CentOS 7 及各类轻量化 Linux VPS）。
4. **Ed25519 + SHA-256 双重验签**：每次发布统一生成 `index.json` 与 `index.json.sig`，TinyCron 客户端拉取安装时强制验证内置官方公钥签名与包体哈希。

## 已收录官方插件

| 插件 ID | 名称 | 简介 | 支持架构 |
| :--- | :--- | :--- | :--- |
| `ssl-cert-watch` | SSL 证书到期巡检 | 批量探测 HTTPS/TLS 站点证书剩余有效期与链有效性 | `linux/amd64`, `linux/arm64` |
| `cf-ddns` | Cloudflare 动态 DNS 同步 | 自动监测公网 IP 变更并同步 Cloudflare A/AAAA 解析记录 | `linux/amd64`, `linux/arm64` |
| `http-probe-pro` | HTTP/API 深度拨测 | 支持自定义请求头/Body、状态码/正文断言与延迟阈值告警 | `linux/amd64`, `linux/arm64` |
| `s3-backup` | S3 / R2 加密备份与轮转 | 零依赖 SigV4 流式打包目录、可选分块 AES-256-GCM 加密上传并按份数轮转清理 | `linux/amd64`, `linux/arm64` |

## 在 TinyCron 中使用

- **Web 控制台**：进入「插件管理」页面，即可直接在「官方策展插件仓库」卡片中搜索并一键验签安装或升级。
- **CLI 命令行**：
  ```bash
  tc plugin search
  tc plugin install ssl-cert-watch
  tc plugin upgrade cf-ddns
  ```
- **国内 VPS 加速（可选）**：在服务端 `/opt/tinycron/config.yaml` 的 `registry.mirror_prefix` 填写 GitHub 反代前缀即可；所有校验仍由 TinyCron 内置官方公钥保障，不怕镜像站篡改。

## 本地开发与构建索引

详见 [CONTRIBUTING.md](./CONTRIBUTING.md)。
