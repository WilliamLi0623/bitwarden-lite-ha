# 发布签核

每项填 `PASS`、`FAIL`、`NOT_RUN` 或 `BLOCKED`，并附证据路径。任何一项不是 `PASS` 时，不得发布对应范围。

| 项目 | 结果 | 证据 | 签核人 |
|---|---|---|---|
| 版本与镜像 digest 清单、SBOM | NOT_RUN | | |
| 业务路由覆盖，未通过路径已证明关闭 | NOT_RUN | | |
| 48 个 P0 用例均有明确结果 | NOT_RUN | | |
| 四个架构方向的统计 | NOT_RUN | | |
| 三类错误模型均被测试发现 | NOT_RUN | | |
| 小库接管 p95 ≤120 秒，每次 ≤180 秒 | FAIL | [实机 7 次故障中 4 次超时](../evidence/lab/sudden-failure-2027-01-02.json) | |
| 脱敏原始账本与失败重放 | NOT_RUN | | |
| 不依赖原租户的独立恢复 | NOT_RUN | | |
| 72 小时长稳 | NOT_RUN | | |
| 告警送达 | NOT_RUN | | |
| 30 天费用报告 | NOT_RUN | | |
