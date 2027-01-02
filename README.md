# bitwarden-lite-ha

自托管 Bitwarden Lite 个人密码库的跨租户自动接管方案。

要解决的故障：主节点所属的 Oracle Cloud 租户突然不可访问，无法再登录账号、调用 API 或读取原卷。只要 Cloudflare 正常且仍有一台合格备机，就应在原域名恢复读写，且客户端已确认保存的条目必须可恢复。

> **当前处于 M0 可行性验证阶段，不能用于真实密码库。**
> 写入网关、协调器、自动接管和入口都只有原型。它们已在真实 Cloudflare 和三台实验主机上用合成数据测过：没有丢失已确认的新增条目，但由 1 GB 内存的主机接管时超过时间目标，见 [docs/real-lab.md](docs/real-lab.md)。还没有验证租户真正不可访问的情况，部署 CLI 也没有实现。

## 目标

| 目标 | v1 验收定义 |
|---|---|
| 已确认写入 RPO | 0，仅限计划第 2 节限定的操作和故障 |
| 接管时间 | 小库 p95 ≤120 秒，每次 ≤180 秒 |
| 防脑裂 | 每个已确认父版本最多一个正式后继 |
| 混合架构 | Linux arm64 和 amd64 双向接管 |

完整规范见 [docs/plan.md](docs/plan.md)，进度和未决问题见 [docs/status.md](docs/status.md)。

## 本地测试

需要 Python 3.10 以上，只用标准库，不联网，不接触真实数据。在仓库根目录运行：

```bash
python tests/model.py
python tests/check_create.py --self-test
python tests/check_create.py examples/create-only.synthetic.json
python tests/validate_plan.py
```

本地模型只检查抽象协议。通过不代表 RPO、RTO 或自动接管已经验收。

## M0 实验

`.github/workflows/m0-cross-arch.yml` 在 GitHub 的原生 arm64 和 amd64 runner 上启动官方 Lite 镜像，用合成账号写入条目，再从空目录恢复到另一台机器并解密读回。细节见 [tools/m0/README.md](tools/m0/README.md)。

## 目录

| 路径 | 内容 |
|---|---|
| `docs/` | 计划、进度和发布签核页 |
| `tests/` | 协议模型、故障矩阵、对账器、一致性检查 |
| `examples/` | 合成样例 |
| `internal/`、`cmd/gateway-lab/` | 网关原型，见 [docs/gateway-prototype.md](docs/gateway-prototype.md) |
| `edge/coordinator/`、`internal/edge/` | 协调器 Worker 及其 Go 客户端，见 [docs/coordinator.md](docs/coordinator.md) |
| `edge/entry/`、`internal/entry/` | 入口 Worker 和源站验签，见 [docs/entry.md](docs/entry.md) |
| `internal/agent/` | 自动接管程序，见 [docs/automatic-takeover.md](docs/automatic-takeover.md) |
| `tools/m0/` | M0 实验脚本 |

## 参与和安全

贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)，漏洞报告见 [SECURITY.md](SECURITY.md)，AI 代理须先读 [AGENT.md](AGENT.md)。

## 许可证

[Apache License 2.0](LICENSE)。本项目与 Bitwarden Inc. 无隶属关系，Bitwarden 是其所有者的商标。
