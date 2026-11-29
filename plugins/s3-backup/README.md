# `s3-backup` — 轻量流式 S3 / R2 加密备份插件

零外部重依赖实现 AWS Signature V4，基于磁盘临时文件流式打包并可选进行分块 AES-256-GCM 端到端加密，适用于 512MB 低内存 VPS 向 Cloudflare R2、AWS S3 或 MinIO 进行定时异地备份。

## 安全与运维建议

1. **备份 `/opt/tinycron/data` 时务必填写 `encrypt_passphrase`**：否则 `tinycron.db` 等敏感数据会以未加密归档形态存入对象存储；或通过 `exclude_patterns` 排除 `master.key` 单独离线保管。
2. **最小权限对象存储凭据**：建议在 Cloudflare R2 / AWS IAM 为此任务签发仅限单一 Bucket、且限定前缀路径权限的 Token。
3. **仅清理自身命名备份**：自动轮转（`keep_last`）仅匹配 `<prefix>backup-*.tar.gz` 与 `<prefix>backup-*.tar.gz.enc` 对象，不会误删桶内其他业务文件。

## 离线解密恢复（当启用了 `encrypt_passphrase`）

若下载了 `.tar.gz.enc` 文件，可使用同架构（或本机编译的）`s3-backup` 二进制直接解密：

```bash
printf '%s' '你的加密口令' | ./s3-backup decrypt -in backup-20261129-140000Z.tar.gz.enc -out backup.tar.gz
tar -xzf backup.tar.gz
```
