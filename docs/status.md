# 当前进度

阶段：**M0 可行性验证，进行中。**

## M0 的三个问题

| 问题 | 状态 | 说明 |
|---|---|---|
| 1. 官方镜像能否跨架构从空目录恢复并解密 | 合成数据通过 | 四个方向各 2,001 条全部解密，见 [证据](../evidence/m0/README.md)。未测官方客户端、两步登录和 OCI 实机 |
| 2. 网关能否控制所有受保护写入 | 进行中 | 静态盘点见 [upstream-writers.md](upstream-writers.md)。网关原型对合成客户端、官方命令行和网页端成立，见 [gateway-prototype.md](gateway-prototype.md) 和 [official-clients.md](official-clients.md)。验证器两步登录跨切换通过，见 [two-step-login.md](two-step-login.md)。未测浏览器扩展、桌面端、Android 和通行密钥，后台任务仍绕过网关 |
| 3. 逐次完整快照的成本是否可接受 | 进行中 | 本地部分很低：2,001 条 gzip 后约 0.78 MB，备份和压缩 p95 合计不到 0.1 秒。模拟 10 Mbit/s 上行时，保存 p95 不到 1 秒。官方命令行能等待 10 秒的保存。未测真实 R2 |

## 已知问题

1. **延迟目标矛盾。** 计划 7.4 节允许加密包到 10 MiB，9 节要求保存 p95 ≤5 秒。按 9 节的 10 Mbit/s 上行，仅上传就约 8.4 秒。实测 2,001 条仅约 0.78 MB，建议把小库上限降到 2 MiB，待确认。
2. **租户关联风险。** 多个 OCI 租户若属同一持有人，可能同时失效。自动接管最好包含一台非 OCI 备机。
3. **原配套包缺失。** 模型、矩阵和对账器依据计划正文重写。矩阵中 `basis` 为 `derived` 的用例是补写的，需要复核。
4. **HTTP 200 不代表就绪。** 全新启动时，Lite 在数据库迁移完成前就对外应答，此时注册会返回 500。接管的就绪检查必须核对 schema 版本，不能只看状态码。
5. **刷新令牌也会写库。** 每次刷新都改 Grant 表。若每次写入都发布完整快照，发布次数由在线客户端数量决定，而不只是改密码的次数。网关还必须把 `/identity/connect/token` 当作写操作。

## 尚未开始

真实 Cloudflare 验证（变更清单见 [real-lab.md](real-lab.md)，尚未执行）、跨租户实机、恢复包签名和部署 CLI。

## 2026-12-24 修复与验证

- Agent 和 Gateway 在接管、提交前都拒绝与已发布 `head.Keys` 不一致的收件人集合。显式 `gateway-lab rekey` 保持为密钥集合变化的单独路径。
- Gateway 允许计划 v1 的主密码变更 `POST /api/accounts/password` 作为受保护写入，未知变体仍保持拒绝。
- 创建场景对账器拒绝重复 `item_id` 和缺少对应 takeover 证据的历史。`tests/validate_plan.py`、Go 全套本地测试、Edge TypeScript 检查、shell/Node 语法检查均通过。
- Edge 后端带 `-uplink-bps` 时明确拒绝无法执行的限速组合。自动接管失败会写入 `FAIL` 样本。官方客户端读审计只把 `read changed` 判为失败，正常 `read left` 记录不会误报。
- 故障矩阵已按脱敏 Linux 证据更新：F01–F06 为 `PASS`，F07 为 `BLOCKED`，其余用例继续保持 `NOT_RUN`。F07 的 files 测量有结果，但 Edge 限速测量被明确拒绝，不能合并为 PASS。
- 自动接管组合实验保留了 kill/freeze 的 PASS 样本和后续失败样本，整体不标记为通过。独立 unreachable 实验通过，组合失败原因仍未解析。
- 失败序列已缩小：第三轮撤掉 epoch 3 owner 后，agent-a 获得 epoch 4 claim，但在实验窗口内没有出现 `active` 记录，客户端持续收到 503。Lite 未就绪、容器状态和候选进程阻塞的具体原因仍未区分，保持 `UNRESOLVED`。
- 自动接管结果记录已修复：后续轮次失败会追加独立 `FAIL` 样本，不再覆盖上一轮已完成的 `PASS` 样本。
- x366li-stuff Linux 主机上的 Go 全套测试、race 测试、Edge TypeScript 检查通过。自动接管、官方 CLI/Web、两步登录和 files/Edge 故障矩阵已按实验记录验证；真实 Cloudflare 与跨架构实机仍未运行。
- 未运行真实 Lite、真实 R2/DO、官方桌面端或 Android。上述通过结果不构成真实 RPO、RTO 或跨租户验收。

自动接管在单机实验中通过，见 [automatic-takeover.md](automatic-takeover.md)。接上入口 Worker 后再测 20 轮，p95 约 60 秒，见 [entry.md](entry.md)。

带租约的协调器已在本地模拟器中完成，见 [coordinator.md](coordinator.md)。

恢复包加密已完成，见 [bundle-encryption.md](bundle-encryption.md)。
