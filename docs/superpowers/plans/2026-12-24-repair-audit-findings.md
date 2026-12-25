# Audit Findings Repair Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复已确认的密钥轮换、证据对账和实验测量缺陷，不削弱 M0 的持久化与 fail-closed 保证。

**Architecture:** 普通 Agent/Gateway 只接受与当前发布 head 完全匹配的收件人集合；显式 rekey 仍是唯一允许改变密钥集合的路径。证据检查器独立拒绝重复条目和缺失 takeover 记录；实验脚本显式记录失败状态，Edge 限速参数要么生效要么拒绝组合。

**Tech Stack:** Go、Python、Node.js、GitHub Actions；仅使用合成数据和本地 lab。

**Spec:** `docs/plan.md`、`AGENT.md`、审查报告。

## Global Constraints

- 不接触真实密码库、生产主机、云资源或收费资源。
- 正式快照持久化且收据落盘前不得返回成功。
- 权威状态缺失或可疑时停止服务，不回退 head 或初始化空库。
- 改动协议规则时同步更新 `tests/model.py`；对账器与提交逻辑保持独立。
- 失败、超时和不完整证据不得剔除，使用 `INVALID`/失败状态如实表达。

## Review Focus

- Stale recipient list with still-available private key must not qualify, serve, or publish; cover Agent and Gateway tests.
- Duplicate item IDs must never collapse into a passing restored-state comparison; cover baseline and prior-commit collisions.
- Epoch changes without takeover evidence must be `INVALID`, while no epoch change remains valid.
- Edge `-uplink-bps` must not be silently ignored; cover explicit rejection or effective throttling.
- Failed/incomplete takeover and read-audit samples must remain visible and fail their gate.

---

### Task 1: Enforce recipient-set consistency

**Files:** `internal/agent/agent.go`, `internal/agent/agent_test.go`, `internal/gateway/gateway.go`, `internal/gateway/gateway_test.go`, `tests/model.py` if protocol predicate changes.

- [x] Write failing stale-recipient qualification and publish tests.
- [x] Run focused tests and observe expected failure.
- [x] Require `Recipients.ID()` to equal published `head.Keys` before Agent qualification/serve and before Gateway forwards a write.
- [x] Preserve explicit rekey as the only key-set-changing path and update the existing implicit-rotation test.
- [x] Run focused and package tests.

### Task 2: Harden create-only evidence checker

**Files:** `tests/check_create.py` and its self-tests; update `tests/model.py` only if protocol semantics change.

- [x] Add failing self-tests for duplicate baseline/prior-commit IDs and missing takeover records.
- [x] Run checker self-test and observe the inherited implementation already detects the cases.
- [x] Reject duplicate IDs and epoch transitions lacking exactly corresponding takeover evidence; preserve valid no-takeover baseline-epoch runs.
- [x] Run checker self-test, example parser test, and `tests/validate_plan.py`.

### Task 3: Make lab measurements truthful

**Files:** `cmd/gateway-lab/main.go`, relevant Go tests; `tools/m0/auto.mjs`, `tools/m0/official-clients.sh`, `.github/workflows/m0-official-clients.yml`.

- [x] Add failing tests/assertions for Edge plus uplink limit and failed sample status.
- [x] Implement effective Edge throttling or explicit rejection; never silently ignore the flag.
- [x] Persist per-round outcome/failure and make read-audit findings fail the gate.
- [x] Run shell syntax, Node checks, relevant Go tests, and `tests/validate_plan.py`.

### Task 4: Diagnose `internal/entry` before changing it

**Files:** `internal/entry/worker_test.go` and related implementation only if a reproducible current-code root cause is found.

- [x] Reproduce the narrow test failure.
- [x] Trace the first failing wait/eviction condition.
- [x] Add a regression test only after root cause is established; report the reproduced environment limitation and leave code unchanged.

### Final verification

- [x] Run `python tests/validate_plan.py`.
- [x] Run race verification where available and report the exact environment failures.
- [x] Run `gofmt -l .`, shell syntax checks, and Node syntax/type checks where available.
- [x] Keep real Lite, Cloudflare, official desktop/mobile clients, and non-lab resources `NOT_RUN`. Oracle VPS was used only for synthetic container tests.
