# M0 证据

来源：GitHub Actions 运行 [51432587470](https://github.com/WilliamLi0623/bitwarden-lite-ha/actions/runs/51432587470)，提交 `7b23eff`，镜像 `ghcr.io/bitwarden/lite:2026.11.3`（digest 见工作流）。全部为合成数据，运行在原生 amd64 和 arm64 runner 上，不是 OCI 实机。

## 跨架构恢复

| 方向 | 从空目录恢复后解密比对 | 从启动到就绪 |
|---|---|---:|
| amd64 → arm64 | 2,001 / 2,001 | 24 秒 |
| arm64 → amd64 | 2,001 / 2,001 | 20 秒 |
| amd64 → amd64 | 2,001 / 2,001 | 22 秒 |
| arm64 → arm64 | 2,001 / 2,001 | 26 秒 |

就绪时间含约 10 秒的稳定等待，每个方向只有一次样本，不能当作 RTO。

## 各操作写入的表

两种架构结果一致。

| 操作 | 写入 |
|---|---|
| prelogin、全量同步、revision-date、config、空闲 30 秒 | 未观察到 |
| 新设备登录 | Event、Grant、Device、Cache |
| 刷新令牌 | Grant |
| 新增、修改、软删除、恢复、永久删除 | Cipher、User |

写入都在响应返回前完成，之后 2 秒内没有观察到新增写入。

## 快照

2,001 个条目的数据库约 2.9 MB，gzip 后约 0.78 MB。20 次在线备份的 p95 为 23 至 35 毫秒，gzip 的 p95 为 34 至 35 毫秒。未测加密、上传和发布。
