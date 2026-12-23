# 上游写入路径盘点

对象：`bitwarden/server` 标签 `v2026.11.3`，静态阅读源码所得。对应计划 1.1 节的第 2 个问题和 5.4 节。

## HTTP 路由数量

按源码中的 `[Http*]` 标注计数，含自托管个人版用不到的组织和管理路由。Admin 应用不在内。

| 应用 | GET | POST | PUT | DELETE | PATCH |
|---|---:|---:|---:|---:|---:|
| Api | 203 | 237 | 96 | 51 | 6 |
| Identity | 7 | 6 | 0 | 0 | 0 |
| Icons | 6 | 0 | 0 | 0 | 0 |

`/identity/connect/token` 由身份框架提供，不在上表中，但登录和刷新都走它。

结论：逐条审完全部路由不现实。网关应采用允许清单，只放行 v1 必需操作，其余默认拒绝。

## 绕过 HTTP 的写者

网关看不到这些任务，它们没有 op_id，也没有客户端响应可以扣留。

| 任务 | 宿主 | 周期 | 与个人库的关系 |
|---|---|---|---|
| `DeleteCiphersJob` | Admin | 每天 0 点 | 永久清除回收站中的过期条目 |
| `DeleteAuthRequestsJob` | Admin | 每 15 分钟 | 清理登录请求 |
| `DeleteSendsJob` | Admin | 每 5 分钟 | 清理过期 Send |
| `DatabaseExpiredGrantsJob` | Admin | 每周 | 清理过期会话授权 |
| `DeleteExpiredTwoFactorRememberTokensJob` | Admin | 每周 | 清理记住的两步登录 |
| `EmergencyAccessTimeoutJob` | Api | 每小时 | 紧急访问自动批准，影响账号权限 |
| `ValidateUsersJob` | Api | 每 6 小时 | 校验许可证，可能改变高级状态 |

表中的用途依据任务名称判断，尚未逐个阅读实现。组织和 PAM 相关任务未列出。

`DatabaseMigrationHostedService` 也在 Admin 中。用 `BW_ENABLE_ADMIN=false` 关闭 Admin 可以停掉前五项，但数据库迁移也会一并停掉。

## 待设计决定

1. 关闭 Admin，仅在维护窗口启动它做迁移和清理；或允许清理任务运行，把它们的结果并入下一次正式快照。
2. 未发布的后台删除可能先被读同步看到。清理任务重复执行的结果相同，因此接管后丢失一次清理不违反已确认写入的 RPO，但仍需测试。
3. Api 内的任务没有对应开关，需要逐个确认在个人库中是否真的写库。
