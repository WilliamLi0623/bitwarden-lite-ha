import { DurableObject } from "cloudflare:workers";
import type { EntryApi, Route } from "./api";

export type Phase = "UNINITIALIZED" | "VACANT" | "RECOVERING" | "ACTIVE" | "EVICTED" | "BLOCKED";

/** One process start within one epoch. */
export interface Identity { node: string; epoch: number; boot: string }

/** One published entry in the history. The coordinator assigns seq and epoch. */
export interface Version {
  seq: number; epoch: number; op: string; parent: string;
  key: string; bundle: string; state: string; keys: string;
}

export type Failure =
  | "revoked" | "busy" | "mismatch" | "initialized" | "uninitialized"
  | "held" | "no_standby" | "too_soon" | "blocked" | "stale_head" | "object_missing" | "not_found";

export type Result<T> = ({ ok: true } & T) | { ok: false; error: Failure; detail?: string };

/** An evicted node may not claim for this long, nor may another be evicted. */
const EVICTION_PAUSE_MS = 5 * 60_000;
/** Standbys check in every 10 seconds by default. */
const STANDBY_FRESH_MS = 25_000;

const no = (error: Failure, detail?: string) => ({ ok: false, error, detail }) as const;

type ClusterRow = {
  phase: Phase; epoch: number; owner_node: string; owner_boot: string;
  lease_until: number; renewal: number; ticket_until: number; failed_claims: number;
  head_seq: number; pending_op: string | null;
};



/** Identifies a version and, through its parent, everything before it. */
export const versionId = (v: Pick<Version, "op" | "bundle">) => `${v.op}:${v.bundle}`;

export const objectKey = (epoch: number, op: string) => `epoch-${epoch}/${op}`;

/**
 * The authority for one cluster. Every decision happens inside transactionSync,
 * from state read in that same transaction. Network calls stay outside, and
 * whatever they returned is checked again.
 */
export class Cluster extends DurableObject<Env> implements EntryApi {
  private readonly sql: SqlStorage;
  // Kept in memory only: after a restart it fills up again within one poll.
  private readonly standbys = new Map<string, number>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    ctx.storage.transactionSync(() => {
      this.sql.exec(`CREATE TABLE IF NOT EXISTS cluster (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        phase TEXT NOT NULL, epoch INTEGER NOT NULL,
        owner_node TEXT NOT NULL, owner_boot TEXT NOT NULL,
        lease_until INTEGER NOT NULL, renewal INTEGER NOT NULL,
        ticket_until INTEGER NOT NULL, failed_claims INTEGER NOT NULL,
        head_seq INTEGER NOT NULL, pending_op TEXT)`);
      // UNIQUE parent is a second barrier against forks, besides the checks.
      this.sql.exec(`CREATE TABLE IF NOT EXISTS version (
        seq INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, op TEXT NOT NULL UNIQUE,
        parent TEXT NOT NULL UNIQUE, key TEXT NOT NULL UNIQUE,
        bundle TEXT NOT NULL, state TEXT NOT NULL, keys TEXT NOT NULL)`);
      this.sql.exec("CREATE TABLE IF NOT EXISTS eviction (epoch INTEGER PRIMARY KEY, node TEXT NOT NULL, at INTEGER NOT NULL)");
    });
  }

  private row(): ClusterRow | undefined {
    return this.sql.exec<ClusterRow>("SELECT * FROM cluster WHERE id = 1").toArray()[0];
  }

  private version(where: "seq" | "op", value: number | string): Version | undefined {
    return this.sql.exec<Version & Record<string, SqlStorageValue>>(`SELECT * FROM version WHERE ${where} = ?`, value).toArray()[0];
  }

  private head(c: ClusterRow): Version {
    const head = this.version("seq", c.head_seq);
    if (!head) throw new Error("head is missing from the history");
    return head;
  }

  private insert(v: Version) {
    this.sql.exec("INSERT INTO version VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      v.seq, v.epoch, v.op, v.parent, v.key, v.bundle, v.state, v.keys);
  }

  /** The caller owns the cluster right now, by this object's clock. */
  private owns(c: ClusterRow | undefined, id: Identity): c is ClusterRow & { owned: true } {
    return c?.phase === "ACTIVE" && c.epoch === id.epoch && c.owner_node === id.node &&
      c.owner_boot === id.boot && Date.now() < c.lease_until;
  }

  private setting(name: "LEASE_MS" | "TICKET_MS" | "MAX_FAILED_CLAIMS"): number {
    const value = Number(this.env[name]);
    if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} is not a positive integer`);
    return value;
  }

  async status() {
    const c = this.row();
    if (!c) return { phase: "UNINITIALIZED" as Phase };
    return {
      phase: c.phase, epoch: c.epoch, owner: c.owner_node, head: this.head(c), pending: c.pending_op,
      lease_ms: this.setting("LEASE_MS"), lease_left_ms: Math.max(0, c.lease_until - Date.now()),
      ticket_left_ms: Math.max(0, c.ticket_until - Date.now()), failed_claims: c.failed_claims,
    };
  }

  private lastEviction() {
    return this.sql.exec<{ epoch: number; node: string; at: number }>(
      "SELECT * FROM eviction ORDER BY epoch DESC LIMIT 1").toArray()[0];
  }

  /** A standby reports that it can decrypt `proven`, and learns the status. */
  async standby(node: string, proven: string) {
    const c = this.row();
    if (c && proven === versionId(this.head(c))) this.standbys.set(node, Date.now());
    else this.standbys.delete(node);
    return this.status();
  }

  /** What the public entry needs to route a request. */
  async route(): Promise<Route> {
    const c = this.row();
    const now = Date.now();
    const live = c?.phase === "ACTIVE" && now < c.lease_until;
    return {
      owner: live ? c.owner_node : null, epoch: c?.epoch ?? 0,
      standbys: [...this.standbys].filter(([node, seen]) => now - seen < STANDBY_FRESH_MS && node !== c?.owner_node).map(([node]) => node),
    };
  }

  /**
   * Ends a lease that is still being renewed, because clients cannot reach its
   * owner. The owner loses its authority now. Others may claim only once it has
   * also stopped trusting its last renewal, which takes a third of a lease.
   */
  async evict(epoch: number, reachable: string[]): Promise<Result<{}>> {
    const wait = Math.ceil(this.setting("LEASE_MS") / 3);
    return this.ctx.storage.transactionSync(() => {
      const c = this.row(), now = Date.now();
      if (!c || c.phase !== "ACTIVE" || c.epoch !== epoch || now >= c.lease_until) return no("revoked");
      const ready = reachable.some((node) => node !== c.owner_node && now - (this.standbys.get(node) ?? 0) < STANDBY_FRESH_MS);
      if (!ready) return no("no_standby");
      const last = this.lastEviction();
      if (last && now - last.at < EVICTION_PAUSE_MS) return no("too_soon");
      this.sql.exec("INSERT INTO eviction VALUES (?, ?, ?)", epoch, c.owner_node, now);
      this.sql.exec("UPDATE cluster SET phase = 'EVICTED', lease_until = ?", Math.min(c.lease_until, now + wait));
      return { ok: true };
    });
  }

  /** Creates the first version, once. Lost state is never replaced silently. */
  async init(name: string, first: Version): Promise<Result<{ head: Version }>> {
    const object = await this.stored(name, first);
    return this.ctx.storage.transactionSync(() => {
      if (this.row()) return no("initialized");
      if (!object) return no("object_missing");
      const head = { ...first, seq: 1, epoch: 0, parent: "" };
      this.insert(head);
      this.sql.exec("INSERT INTO cluster VALUES (1, 'VACANT', 0, '', '', 0, 0, 0, 0, 1, NULL)");
      return { ok: true, head };
    });
  }

  /**
   * Starts a new epoch for a standby that has already decrypted `proven`. That
   * bumps the epoch, which revokes the old owner whether or not it is alive.
   */
  async claim(node: string, boot: string, proven: string): Promise<Result<{ epoch: number; head: Version; ticket_ms: number }>> {
    const ticket = this.setting("TICKET_MS"), limit = this.setting("MAX_FAILED_CLAIMS");
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!c) return no("uninitialized");
      if (c.phase === "BLOCKED") return no("blocked");
      const now = Date.now();
      if ((c.phase === "ACTIVE" || c.phase === "EVICTED") && now < c.lease_until) return no("held", `${c.lease_until - now}`);
      if (c.phase === "RECOVERING" && now < c.ticket_until && c.owner_node === node && c.owner_boot === boot) {
        return { ok: true, epoch: c.epoch, head: this.head(c), ticket_ms: c.ticket_until - now }; // answer was lost
      }
      if (c.phase === "RECOVERING" && now < c.ticket_until) return no("held", `${c.ticket_until - now}`);
      const last = this.lastEviction();
      if (last?.node === node && now - last.at < EVICTION_PAUSE_MS) return no("too_soon", `${last.at + EVICTION_PAUSE_MS - now}`);
      const failed = c.phase === "RECOVERING" ? c.failed_claims + 1 : 0;
      if (failed >= limit) {
        this.sql.exec("UPDATE cluster SET phase = 'BLOCKED', failed_claims = ?, pending_op = NULL", failed);
        return no("blocked");
      }
      const head = this.head(c);
      if (proven !== versionId(head)) return no("stale_head");
      this.sql.exec(`UPDATE cluster SET phase = 'RECOVERING', epoch = epoch + 1, owner_node = ?, owner_boot = ?,
        lease_until = 0, renewal = 0, ticket_until = ?, failed_claims = ?, pending_op = NULL`,
        node, boot, now + ticket, failed);
      return { ok: true, epoch: c.epoch + 1, head, ticket_ms: ticket };
    });
  }

  /** Opens the epoch for writes once the candidate runs exactly the frozen head. */
  async ready(id: Identity, running: string): Promise<Result<{ lease_ms: number }>> {
    const lease = this.setting("LEASE_MS");
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!c || c.epoch !== id.epoch || c.owner_node !== id.node || c.owner_boot !== id.boot) return no("revoked");
      if (this.owns(c, id)) return { ok: true, lease_ms: lease }; // the first answer was lost
      if (c.phase !== "RECOVERING" || Date.now() >= c.ticket_until) return no("revoked");
      if (running !== versionId(this.head(c))) return no("stale_head");
      this.sql.exec("UPDATE cluster SET phase = 'ACTIVE', lease_until = ?, ticket_until = 0, failed_claims = 0",
        Date.now() + lease);
      return { ok: true, lease_ms: lease };
    });
  }

  /** Extends a lease that is still valid. Late or repeated renewals do nothing. */
  async renew(id: Identity, renewal: number): Promise<Result<{ lease_ms: number }>> {
    const lease = this.setting("LEASE_MS");
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!this.owns(c, id)) return no("revoked");
      if (renewal <= c.renewal) return no("mismatch");
      this.sql.exec("UPDATE cluster SET lease_until = ?, renewal = ?", Date.now() + lease, renewal);
      return { ok: true, lease_ms: lease };
    });
  }

  /**
   * Gives up the lease or recovery ticket early, so the next node need not wait.
   * An unfinished operation is abandoned: without the lease it can no longer
   * publish, and the next claim clears it.
   */
  async resign(id: Identity): Promise<Result<{}>> {
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!c || c.epoch !== id.epoch || c.owner_node !== id.node || c.owner_boot !== id.boot) return no("revoked");
      // An evicted owner still has to wait: other requests may be in flight.
      if (c.phase !== "EVICTED") this.sql.exec("UPDATE cluster SET lease_until = 0, ticket_until = 0");
      return { ok: true };
    });
  }

  async reserve(id: Identity, op: string): Promise<Result<{ parent: Version }>> {
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!this.owns(c, id)) return no("revoked");
      if (this.version("op", op)) return no("mismatch");
      if (c.pending_op !== null && c.pending_op !== op) return no("busy", c.pending_op);
      this.sql.exec("UPDATE cluster SET pending_op = ?", op);
      return { ok: true, parent: this.head(c) };
    });
  }

  /** Drops a reservation that changed nothing. Safe to repeat. */
  async release(id: Identity, op: string): Promise<Result<{}>> {
    return this.ctx.storage.transactionSync(() => {
      const c = this.row();
      if (!this.owns(c, id)) return no("revoked");
      if (this.version("op", op)) return no("mismatch");
      if (c.pending_op === op) this.sql.exec("UPDATE cluster SET pending_op = NULL");
      return { ok: true };
    });
  }

  /** May this caller upload the object for its pending operation? */
  async mayUpload(id: Identity, key: string): Promise<Result<{}>> {
    const c = this.row();
    if (!this.owns(c, id)) return no("revoked");
    if (c.pending_op === null || key !== objectKey(id.epoch, c.pending_op)) return no("mismatch");
    return { ok: true };
  }

  /**
   * Advances the head and stores the receipt in one transaction. Repeating an
   * identical publish returns the first receipt but grants no authority.
   */
  async publish(name: string, id: Identity, v: Version): Promise<Result<{ version: Version }>> {
    const object = await this.stored(name, v);
    return this.ctx.storage.transactionSync(() => {
      const done = this.version("op", v.op);
      if (done) {
        const same = done.parent === v.parent && done.key === v.key && done.bundle === v.bundle &&
          done.state === v.state && done.keys === v.keys;
        return same ? { ok: true, version: done } : no("mismatch");
      }
      const c = this.row();
      if (!this.owns(c, id)) return no("revoked");
      const head = this.head(c);
      if (c.pending_op !== v.op || v.parent !== versionId(head) || v.key !== objectKey(id.epoch, v.op)) {
        return no("mismatch");
      }
      if (!object) return no("object_missing");
      const version = { ...v, seq: head.seq + 1, epoch: id.epoch };
      this.insert(version);
      this.sql.exec("UPDATE cluster SET head_seq = ?, pending_op = NULL", version.seq);
      return { ok: true, version };
    });
  }

  async receipt(op: string): Promise<Result<{ version: Version }>> {
    const version = this.version("op", op);
    return version ? { ok: true, version } : no("not_found");
  }

  /** Lets candidates try again after a person has looked at what went wrong. */
  async unblock(): Promise<Result<{}>> {
    return this.ctx.storage.transactionSync(() => {
      if (this.row()?.phase !== "BLOCKED") return no("mismatch");
      this.sql.exec("UPDATE cluster SET phase = 'VACANT', failed_claims = 0");
      return { ok: true };
    });
  }

  /** The object exists with exactly this content, as checked by R2 on upload. */
  private async stored(name: string, v: Version): Promise<boolean> {
    const object = await this.env.BUNDLES.head(`${name}/${v.key}`);
    return !!object?.checksums.sha256 && hex(object.checksums.sha256) === v.bundle && object.size > 0;
  }
}

export const hex = (data: ArrayBuffer) =>
  [...new Uint8Array(data)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
