# 贡献指南（PR 规范与审核红线）

感谢为 TinyCron 插件生态贡献开源插件！为保障所有 512MB 低内存 VPS 用户的系统安全与稳定性，所有 PR 必须严格遵守以下规范：

## 1. 强制审核红线（方案 3A）

- **禁止要求提权**：插件必须能够在普通低权限 `tinycron` 用户下正常完成全部功能，**严禁**依赖 `root`、`sudo`、`iptables`、systemd 控制或读取宿主机敏感系统目录。
- **禁止外部运行时依赖**：仅允许使用 Go 标准库与版本化的 `github.com/xinjay/TinyCron/sdk`（及少量审计通过的纯 Go 轻量库）；禁止 `runtime: shell` 调宿主机 Python/Node 等环境。
- **密钥必须走 `Secrets` + `stdin`**：API Token、Cookie、密码等凭据必须声明在 `manifest.yaml` 的 `secrets:` 中并通过 `in.GetSecret(...)` 读取，严禁写入普通 `params` 或明文打印到日志。
- **低内存安全**：响应体读取必须使用 `io.LimitReader` 设上限（建议 <= 1MB），并发协程数受控，支持 `ctx.Done()` 超时与取消信号。

## 2. 目录与提交结构

每个插件放在 `plugins/<plugin-id>/` 下，必须包含：

- `manifest.yaml`：包含 `id`、`name`、`version`、`description`、`runtime: binary`、`entrypoint`、`author`、`license`、`source_url`、`params`、`secrets`。
- `go.mod`：直接引用正式版本化的 SDK，例如 `require github.com/xinjay/TinyCron/sdk v0.1.0`（不得保留本地 `replace` 路径）。
- `main.go`：使用 `sdk.Run(...)` 入口。
- `main_test.go`：基于 `httptest` 等不依赖外部公网的单元测试。

## 3. 本地自测

```bash
cd plugins/<your-plugin>
go vet ./...
go test -race ./...
tc plugin test .
```
