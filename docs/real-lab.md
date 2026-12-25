# 真实环境实验

> **已部署实验环境。** 仅使用合成数据，没有接触现有的 Bitwarden 主机。清理仍使用 `lab.sh remove`，R2 桶和三条 Tunnel 的 DNS 记录需要手动删除。

脚本在 [deploy/lab](../deploy/lab)。主机和域名写在被 git 忽略的 `deploy/lab/lab.env`。

## 会新增的内容

| 位置 | 新增 | 移除方式 |
|---|---|---|
| Cloudflare | 1 个 R2 桶，2 个 Worker（其中一个含 Durable Object），3 条 Tunnel，5 个新子域名 | `lab.sh remove`，R2 桶和 3 条 Tunnel 的 DNS 记录需手动删除 |
| 每台主机 | 24 个 Debian 官方软件包，用户 `bwha-lab`，3 个目录，2 个 systemd 服务，只在本机监听的 8181 和 8281 端口 | `lab.sh remove`，只卸载本次新增且没有其他程序依赖的包 |

不改防火墙、路由、内核参数和现有服务，不开放公网端口，不使用 Docker，不新建 OCI 资源。

## 为什么用无需 root 的 Podman

部分主机承担路由。Docker 会加入自己的防火墙规则，并可能改变转发策略。无需 root 的 Podman 在用户态处理网络，不碰这些设置。

## 主机上的保护

- `lab.sh` 拒绝指向不含 `lab` 标记的域名或重复主机地址（F46），且不会覆盖已有 DNS 记录。
- 解密后的数据只放在内存文件系统，服务停止后消失。系统启用了交换分区时，内存内容仍可能被换出。
- 实验主机上的 `bwha-lab-agent` 上限 800 MB，`bwha-lab-tunnel` 另设上限 120 MB。实际主机总内存约 1 GB，允许使用交换空间完成 Lite 初始化。
- 隧道入口将 `originRequest.httpHostHeader` 固定为 `ENTRY_HOST`，避免内部隧道子域名泄露到 OIDC 发现文档或跳转链接中。
- 停止服务会连同 Lite 一起停掉。

## 真实实验结果

- Cloudflare R2、coordinator、entry 和三条 Tunnel 已部署。Durable Object 保留了 seq 1 的初始恢复点。
- 官方 CLI 经入口成功读取 2,001 条目，并新增第 2,002 条。保存后 head 到达 seq 6。
- 停止原主节点的 agent 和 Tunnel 后，第一次接管暴露出 60 秒恢复票据不足以覆盖 Debian 小主机的 Lite 初始化。coordinator ticket 已调整为 600 秒，Lite 启动窗口调整为 10 分钟。
- 修复后，TYO 节点在 Lite 启动约 188.6 秒后进入 ACTIVE，入口恢复 200。新 CLI 会话接管后读回 2,002 条目，未发现已确认条目丢失。
- 三台节点的 agent 和 Tunnel 最终均为 enabled。Tunnel 配置权限已固定为 `root:bwha-lab` 的 640，三条 Tunnel 都有 Cloudflare 连接。
- 低内存主机的迁移会使用约 300 MB swap。该结果属于合成实验，不能推广到生产密码库。
- 资源对比实验显示，约 1 GB 内存主机接管约 188.6–197.1 秒，而约 12 GB 内存主机接管约 28.1 秒，其中 Lite 启动约 23 秒。提升 standby 内存是当前最有效的接管优化，优先保证至少一台大内存 standby。

### 未决验证

- 安装前快照没有完整记录 iptables/nft 规则正文，无法据此宣称网络规则完全不变。当前只确认没有执行显式防火墙修改命令。
- Debian 包启用了 `netavark-firewalld-reload.service`。三台主机没有 firewalld，服务只保持监听，日志没有显示重载或改规则事件。是否把它列入允许的安装变更仍需人工决定。

## CI 验证

[运行 51712071505](https://github.com/WilliamLi0623/bitwarden-lite-ha/actions/runs/51712071505)（提交 `c7d1d28`）与 [运行 51713454529](https://github.com/WilliamLi0623/bitwarden-lite-ha/actions/runs/51713454529)（提交 `a3e27c6`），在 GitHub 的一次性 Ubuntu 24.04 机器上，amd64 和 arm64 都通过：安装后能接管，防火墙、转发、网卡和路由不变，端口只在本机监听，磁盘上没有解密后的数据库，强杀后恢复，重复安装正常，卸载后不留文件和用户。当主时内存峰值 430 至 437 MB。

目标主机是 Debian 13，Podman 版本不同，Tunnel 部分也没有在 CI 中测过。另外 `Lab seed` 制品仅保留 1 天，执行 `lab.sh seed` 前如已过期需先重跑一次 `Lab seed`。

## 用量估算

空闲时，主节点每 5 秒续约，两台备机每 10 秒查询，合计每天约 34,560 次请求。Worker 和 Durable Object 各计一次，免费额度都是每天 100,000 次，与账号里的其他项目共用。

存储按每次保存约 0.84 MB 计算，1,000 次保存约 0.84 GB，R2 免费额度是 10 GB·月。实验期间没有自动清理。

免费计划超出 Worker 或 Durable Object 额度时会报错，不会扣费。R2 超出免费额度会计费。
