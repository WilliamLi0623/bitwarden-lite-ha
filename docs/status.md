# 当前进度

阶段：**M0 可行性验证，进行中。**

## M0 的三个问题

| 问题 | 状态 | 说明 |
|---|---|---|
| 1. 官方镜像能否跨架构从空目录恢复并解密 | 合成数据通过 | 四个方向各 2,001 条全部解密，见 [证据](../evidence/m0/README.md)。官方客户端和两步登录见第 2 项，实机见 [real-lab.md](real-lab.md) |
| 2. 网关能否控制所有受保护写入 | 进行中 | 静态盘点见 [upstream-writers.md](upstream-writers.md)。网关原型对合成客户端、官方命令行和网页端成立，见 [gateway-prototype.md](gateway-prototype.md) 和 [official-clients.md](official-clients.md)。验证器两步登录跨切换通过，见 [two-step-login.md](two-step-login.md)。未测浏览器扩展、桌面端、Android 和通行密钥，后台任务仍绕过网关 |
| 3. 逐次完整快照的成本是否可接受 | 进行中 | 本地部分很低：2,001 条 gzip 后约 0.78 MB，备份和压缩 p95 合计不到 0.1 秒。模拟 10 Mbit/s 上行时，保存 p95 不到 1 秒。官方命令行能等待 10 秒的保存。真实 R2 只在实验主机上少量用过，没有统计保存耗时。1 GB 主机刚接管时，有一次登录超过网关 30 秒的上限 |

## 已知问题

1. **延迟目标矛盾。** 计划 7.4 节允许加密包到 10 MiB，9 节要求保存 p95 ≤5 秒。按 9 节的 10 Mbit/s 上行，仅上传就约 8.4 秒。实测 2,001 条仅约 0.78 MB，建议把小库上限降到 2 MiB，待确认。
2. **租户关联风险。** 多个 OCI 租户若属同一持有人，可能同时失效。自动接管最好包含一台非 OCI 备机。
3. **原配套包缺失。** 模型、矩阵和对账器依据计划正文重写。矩阵中 `basis` 为 `derived` 的用例是补写的，需要复核。
4. **HTTP 200 不代表就绪。** 全新启动时，Lite 在数据库迁移完成前就对外应答，此时注册会返回 500。接管的就绪检查必须核对 schema 版本，不能只看状态码。
5. **刷新令牌也会写库。** 每次刷新都改 Grant 表。若每次写入都发布完整快照，发布次数由在线客户端数量决定，而不只是改密码的次数。网关还必须把 `/identity/connect/token` 当作写操作。

## 尚未开始

真实 Cloudflare 和三台合成实验主机已完成初步验证，结果见 [real-lab.md](real-lab.md)。跨租户业务故障、恢复包签名和部署 CLI 仍未完成。

## 2026-12-24 至 2026-12-25 修复与验证

- Agent 和 Gateway 在接管、提交前都拒绝与已发布 `head.Keys` 不一致的收件人集合。显式 `gateway-lab rekey` 保持为密钥集合变化的单独路径。
- Gateway 允许计划 v1 的主密码变更 `POST /api/accounts/password` 作为受保护写入，未知变体仍保持拒绝。入口 Worker 额外拒绝外部客户端直接访问 `/.bwha/` 内部路径。
- 创建场景对账器拒绝重复 `item_id` 和缺少对应 takeover 证据的历史。`tests/validate_plan.py`、Go 全套本地测试、Edge TypeScript 检查、shell/Node 语法检查均通过。
- Edge 后端带 `-uplink-bps` 时明确拒绝无法执行的限速组合。自动接管失败会写入 `FAIL` 样本。官方客户端读审计只把 `read changed` 判为失败，正常 `read left` 记录不会误报。
- 故障矩阵按脱敏 Linux 证据与 GitHub Actions 核验更新：F01–F06 双后端（`files` / `edge`）各跑通一轮。2027-01-02 起改记为 `INVALID`：只有单机手动恢复，没有达到规定的 10 轮、四个架构方向和自动接管，F07 为 `BLOCKED`（`files` 后端 PASS，但 `edge` 后端拒绝 `-uplink-bps`，在 [m0-gateway.yml](../.github/workflows/m0-gateway.yml) 中排除，不合并为双后端 PASS），其余用例保持 `NOT_RUN`。
- 2026-12-24 本地主机上曾复现组合自动接管第三轮 `epoch 4` 超时；2026-12-25 修复容器状态仅读 stdout、Podman 隔离与入口/部署脚本加固后，提交 `087f17f` 在 `gateway-prototype` 分支上全部 6 个 GitHub Actions 工作流均已通过：`Checks`（`51715943421`）、`M0 gateway faults`（13/13，不含已排除的 `edge F07`，`51715943510`）、`M0 official clients`（`direct`/`gateway`/`two-factor`，`51715943501`）、`M0 automatic takeover`（amd64/arm64 各 2 批，`51715943396`）、`Lab node install`（amd64/arm64，`51715943541`）以及 `M0 cross-arch restore`（四个方向，`51715941975`）。
- 未运行真实 Cloudflare、真实 R2/DO、跨租户实机、官方桌面端或 Android。上述通过结果仅基于合成数据与本地模拟器，不构成真实 RPO、RTO 或跨租户验收。

## 自动接管与实机实验

自动接管在单机实验中通过，见 [automatic-takeover.md](automatic-takeover.md)。接上入口 Worker 后再测 20 轮，p95 约 60 秒，见 [entry.md](entry.md)。

带租约的协调器已在本地模拟器中完成，见 [coordinator.md](coordinator.md)。

恢复包加密已完成，见 [bundle-encryption.md](bundle-encryption.md)。

2026-12-25 已在三台独立实验主机上部署合成环境，官方 CLI 经入口读写 2,002 个条目成功，主机网络配置前后无变化。接管**未达标**：从申领到开始服务，12 GB 主机 23 至 28 秒，两台 1 GB 主机 140 至 192 秒，超过单次 180 秒的门槛，端到端时间没有测量，此前还有 21 个任期失败。全部样本见 [real-lab.md](real-lab.md)。

2027-01-01 起，内存低于约 2 GB 的实验主机会让其他备用节点先申领。部署时重启主节点，由 12 GB 主机接管，入口约 34 秒后恢复，上一次部署由 1 GB 主机接管时约 196 秒。这次没有看到小主机等待的记录，所以不能把改善归因于这项改动。详情见 [real-lab.md](real-lab.md)。

2027-01-02 在三台实验主机上制造了 7 次主节点突然故障（强杀和冻结），全部接管成功，没有丢失已确认的写入，旧主节点醒来后没有应答写入。接管时间**未达标**：12 GB 主机 3 次为 57.5 至 60.4 秒，1 GB 主机 4 次为 280.7 至 661.5 秒，全部超过单次 180 秒的门槛。要达标，备用主机需要更多内存，或者大幅降低 Lite 在小主机上的启动和响应时间。只测了新增条目，没有测修改、删除和独立冷恢复，也没有测过整机断电、真实网络分区和租户被封。
