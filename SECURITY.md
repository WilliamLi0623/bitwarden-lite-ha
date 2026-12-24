# 安全策略

## 支持状态

目前没有可用于生产的版本。请勿用本仓库的代码管理真实密码库。

## 报告漏洞

不要在公开 issue 中描述漏洞，也不要附上真实密码库、恢复包、令牌或日志。

- 仓库公开后，请使用 GitHub 的 **Security → Report a vulnerability** 私下报告。
- 仓库私有期间，协作者请直接联系仓库所有者。

报告请包含受影响的提交、复现步骤（仅用合成数据）和影响。这是个人维护的项目，不承诺固定的响应时限。

Bitwarden 自身的漏洞请按 [Bitwarden 的安全页面](https://bitwarden.com/security/) 报告给上游。

## 重点关注

- 旧任期或已撤权节点仍能推进正式历史
- 正式快照持久化前返回成功
- 已确认的写入丢失、已删除的条目复活
- 绕过 Worker 直接访问源站
- 日志、CI 或制品泄露密码、会话、密钥或恢复包
- 空库、旧库或错误密钥被当作正常状态启动

## 信任边界

默认设计在 Cloudflare 边缘终止 TLS，因此 Cloudflare 在信任边界内。Bitwarden 客户端对条目内容做端到端加密，但邮箱、元数据、登录哈希和会话仍会经过代理。

本项目的恢复包在离开节点前加密，见 [docs/bundle-encryption.md](docs/bundle-encryption.md)。Lite 自带的备份包不加密，其中的 `data-protection` 密钥是明文，不得离开节点。
