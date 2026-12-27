export type EnforceAction = 'isolate-device' | 'block-destination';

export interface EnforcerOptions {
  /** Default `dry-run`: scripts are returned and nothing is applied. */
  mode?: 'dry-run' | 'approve';
  /** Applies one nftables script. Required in `approve` mode. It must have its own timeout. */
  run?: (script: string) => Promise<unknown> | unknown;
  /** What may never be blocked. `approve` mode needs at least one MAC. */
  protect?: {
    /** Device ids as the engine knows them: locks, alarms, medical, building control. */
    devices?: string[];
    /** The gateway and the upstream router. */
    macs?: string[];
    /** Addresses or CIDR ranges, such as the DNS server. */
    addresses?: string[];
  };
  /** Maps a device id to its MAC. Default: the id is the MAC. */
  macOf?: (device: string) => string | null | undefined;
  /** Called with every audit entry. An error thrown here is ignored. */
  onAudit?: (entry: AuditEntry) => void;
  clock?: () => number;
  /** Default 10 minutes. */
  ttlMs?: number;
  /** Default and upper bound 24 hours. */
  maxTtlMs?: number;
  /** Default 1 hour. */
  pendingMs?: number;
  /** Default 24 hours. */
  rejectMs?: number;
  /** Default 256. */
  maxPending?: number;
  /** Default 32. */
  maxActive?: number;
  /** Default 10. */
  maxPerHour?: number;
  /** Default 1000. */
  auditCap?: number;
}

export interface Proposal {
  id: string;
  status: 'pending' | 'dry-run' | 'unconfirmed' | 'active';
  action: EnforceAction;
  device: string;
  mac: string;
  address: string | null;
  family: 'ipv4' | 'ipv6' | null;
  detector: string;
  severity: string;
  actual: string;
  expected: string;
  anomalyId: string;
  /** One plain sentence. It contains device text, so escape it before HTML. */
  summary: string;
  count: number;
  createdTs: number;
  /** When the proposal lapses, or when the block ends once approved. */
  expiresTs: number;
  approvedBy: string | null;
  approvedTs: number | null;
}

export interface AuditEntry {
  ts: number;
  event:
    | 'proposed'
    | 'skipped'
    | 'proposal-expired'
    | 'rejected'
    | 'dry-run'
    | 'applied'
    | 'apply-failed'
    | 'undone'
    | 'block-expired'
    | 'started'
    | 'stopped';
  id: string | null;
  action: EnforceAction | null;
  device: string | null;
  address: string | null;
  detector: string | null;
  by: string | null;
  reason: 'protected' | 'no-mac' | 'no-address' | 'pending-full' | null;
}

export interface EnforcerCheckpoint {
  v: 1;
  active: Proposal[];
}

export interface Enforcer {
  consider(anomaly: object): Proposal | null;
  start(): Promise<{ script: string }>;
  approve(id: string, opts: { by: string; ttlMs?: number }): Promise<Proposal & { script: string }>;
  reject(id: string, opts: { by: string }): void;
  undo(id: string, opts: { by: string }): Promise<void>;
  stop(opts: { by: string }): Promise<void>;
  pending(): Proposal[];
  active(): Proposal[];
  audit(): AuditEntry[];
  checkpoint(): EnforcerCheckpoint;
  restore(data: EnforcerCheckpoint): void;
}

export class EnforceError extends Error {
  code: string;
}

export const PLAYBOOK: Readonly<Record<string, EnforceAction>>;
export function createEnforcer(opts?: EnforcerOptions): Enforcer;

declare const api: {
  createEnforcer: typeof createEnforcer;
  EnforceError: typeof EnforceError;
  PLAYBOOK: typeof PLAYBOOK;
};
export default api;
