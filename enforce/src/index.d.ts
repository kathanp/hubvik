export type EnforceAction = 'isolate-device' | 'block-destination' | 'slow-device';

/**
 * Runs `nft` with these arguments and returns what it prints. `input` goes to its
 * standard input. It must throw when the command fails.
 */
export type ReadFirewall = (args: string[], input?: string) => Promise<string> | string;

/** What a check of the firewall found. `checked` is false when there was nothing to check. */
export interface VerifyResult {
  checked: boolean;
  /** The blocks are in the firewall now. */
  ok: boolean;
  /** Something was missing or extra, and it was put right. */
  repaired: boolean;
}

export interface EnforcerOptions {
  /**
   * Default `auto`: a clear attack is blocked at once and the owner is told after.
   * `approve`: a person approves each block.
   */
  mode?: 'auto' | 'approve';
  /** Default true. The same decisions are made and reported, and the firewall is not touched. */
  dryRun?: boolean;
  /** Applies one nftables script. Required when `dryRun` is false. */
  run?: (script: string) => Promise<unknown> | unknown;
  /** Reads the firewall back. Turns on the check that blocks are there, and packet counts. */
  read?: ReadFirewall;
  /** Default 1 minute. How often `tick` reads the firewall back. */
  verifyMs?: number;
  /** Tells the owner what happened. Required in `auto` mode. An error thrown here is audited. */
  onNotify?: (notice: Notice) => unknown;
  /** What may never be blocked. `dryRun: false` needs at least one MAC. */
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
  /** A friendly name for messages. Default: the device id. */
  nameOf?: (device: string) => string | null | undefined;
  /** Detectors that block with no person. Default: every playbook entry with `auto: true`. */
  autoDetectors?: string[];
  /** Block lengths for the first, second, and later time. Default 10 minutes, 1 hour, 24 hours. */
  autoSteps?: [number, number, number];
  /** Default 3. One more device than this inside `autoWindowMs` pauses automatic blocking. */
  maxAutoDevices?: number;
  /** Default 10 minutes. */
  autoWindowMs?: number;
  /** Default 24 hours. How long after a block a return counts as the same attack. */
  strikeMs?: number;
  /** Default 1 hour. The same "not blocked" message is sent once per this time. */
  notifyMs?: number;
  /** Default 10 seconds. A slower `run` counts as failed. */
  runTimeoutMs?: number;
  /**
   * Default false. Also stop a blocked device from reaching devices on the same
   * network, when that traffic passes a Linux bridge on this gateway.
   */
  sameNetwork?: boolean;
  /**
   * Runs `hostapd_cli` with these arguments, to take a blocked device off the Wi-Fi.
   * Not tested on real Wi-Fi.
   */
  wifi?: (args: string[]) => Promise<unknown> | unknown;
  /**
   * Default false. After an automatic block of a device ends, keep it slow for `slowMs`
   * before it gets its full speed back.
   */
  watchAfter?: boolean;
  /** Default 10 minutes. How long a suspicious device is slowed down. */
  slowMs?: number;
  /** Default 20. Packets each second that a slowed device may send. */
  slowPerSecond?: number;
  /** Default 16. Slowed devices at one time. */
  maxSlow?: number;
  /** Called with every audit entry. An error thrown here is ignored. */
  onAudit?: (entry: AuditEntry) => void;
  clock?: () => number;
  /** Length of a block a person approves. Default 10 minutes. */
  ttlMs?: number;
  /** Default and upper bound 24 hours. */
  maxTtlMs?: number;
  /** Default 1 hour. */
  pendingMs?: number;
  /** Default 24 hours. An undone or rejected block is not repeated for this long. */
  rejectMs?: number;
  /** Default 256. */
  maxPending?: number;
  /** Default 32. */
  maxActive?: number;
  /** Default 10. Counted separately for people and for automatic blocks. */
  maxPerHour?: number;
  /** Default 1000. */
  auditCap?: number;
}

export interface Proposal {
  id: string;
  status: 'pending' | 'unconfirmed' | 'active';
  dryRun: boolean;
  /** True when no person approved it. */
  automatic: boolean;
  action: EnforceAction;
  device: string;
  mac: string;
  address: string | null;
  family: 'ipv4' | 'ipv6' | null;
  detector: string;
  /** Every detector that named this target. */
  reasons: string[];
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
  /** Packets this block stopped, as last read. Null without `read`, and for `slow-device`. */
  stopped: number | null;
  /** The places a blocked device may still reach, so it can be fixed. */
  repair: { places: string[]; by: string } | null;
  /** Devices at home it contacted in the hour before the block. Needs `observe`. */
  touched: string[];
  /** True when a device is kept slow for a while after its block. */
  watch: boolean;
}

export type NotBlockedReason =
  | 'protected'
  | 'no-mac'
  | 'no-address'
  | 'pending-full'
  | 'quiet'
  | 'not-automatic'
  | 'not-started'
  | 'paused'
  | 'too-many-active'
  | 'too-many-per-hour'
  | 'run-failed';

export interface Notice {
  ts: number;
  kind: 'blocked' | 'slowed' | 'not-blocked' | 'ended' | 'paused' | 'repaired' | 'check-failed';
  urgent: boolean;
  dryRun: boolean;
  /** Plain words for the owner. It contains device text, so escape it before HTML. */
  message: string;
  reason: NotBlockedReason | null;
  /** Pass this to `approve`, `reject`, or `undo`. */
  id: string | null;
  device: string | null;
  detector: string | null;
  address: string | null;
  untilTs: number | null;
}

export interface AuditEntry {
  ts: number;
  event:
    | 'proposed'
    | 'skipped'
    | 'proposal-expired'
    | 'rejected'
    | 'applied'
    | 'watched'
    | 'apply-failed'
    | 'undone'
    | 'block-expired'
    | 'started'
    | 'stopped'
    | 'paused'
    | 'resumed'
    | 'notify-failed'
    | 'ask-first'
    | 'allow-auto'
    | 'wifi-off'
    | 'wifi-on'
    | 'wifi-failed'
    | 'repair-opened'
    | 'repair-closed'
    | 'repaired'
    | 'check-failed';
  id: string | null;
  action: EnforceAction | null;
  device: string | null;
  address: string | null;
  detector: string | null;
  /** Every detector that named this target. */
  reasons: string[];
  by: string | null;
  /** A `NotBlockedReason`, a detector id, or a MAC, depending on `event`. */
  reason: string | null;
  /** Packets the block had stopped, as last read. */
  packets: number | null;
  dryRun: boolean;
}

export interface EnforcerCheckpoint {
  v: 1;
  dryRun: boolean;
  paused: boolean;
  active: Proposal[];
  quiet: Array<[string, number]>;
  strikes: Array<[string, number, number]>;
  askFirst: string[];
  /** Rows of detector and device. */
  askFirstFor: Array<[string, string]>;
  offWifi: string[];
}

export interface Enforcer {
  consider(anomaly: object): Proposal | null;
  /** Every event the engine gets. Repair mode and `touched` need it. */
  observe(event: object): void;
  start(): Promise<{ script: string }>;
  approve(id: string, opts: { by: string; ttlMs?: number }): Promise<Proposal & { script: string }>;
  reject(id: string, opts: { by: string }): void;
  undo(id: string, opts: { by: string }): Promise<void>;
  /** Let a blocked device reach only these names or public addresses, over web ports. */
  repair(id: string, opts: { by: string; places: string[] }): Promise<void>;
  endRepair(id: string, opts: { by: string }): Promise<void>;
  /** Read the blocks back, count packets, and put missing blocks back. */
  verify(): Promise<VerifyResult>;
  stop(opts: { by: string }): Promise<void>;
  resume(opts: { by: string }): void;
  /** This detector waits for a person from now on, for all devices or for one. */
  askFirst(detector: string, opts: { by: string; device?: string }): void;
  /** Gives a detector its automatic blocking back. */
  allowAuto(detector: string, opts: { by: string; device?: string }): void;
  tick(): void;
  settled(): Promise<void>;
  status(): {
    mode: 'auto' | 'approve';
    dryRun: boolean;
    started: boolean;
    paused: boolean;
    askFirst: string[];
    askFirstFor: Array<{ detector: string; device: string }>;
  };
  pending(): Proposal[];
  active(): Proposal[];
  audit(): AuditEntry[];
  checkpoint(): EnforcerCheckpoint;
  restore(data: EnforcerCheckpoint): void;
}

/** Options that `createFence` and `createGroups` share. */
export interface LeasedOptions {
  /** Default true. Messages are sent and the firewall is not touched. */
  dryRun?: boolean;
  run?: (script: string) => Promise<unknown> | unknown;
  read?: ReadFirewall;
  onNotify?: (notice: FenceNotice) => unknown;
  onAudit?: (entry: FenceAuditEntry) => void;
  protect?: EnforcerOptions['protect'];
  macOf?: (device: string) => string | null | undefined;
  nameOf?: (device: string) => string | null | undefined;
  clock?: () => number;
  /** Default 1 hour. Rules run out after this when `tick()` stops. */
  leaseMs?: number;
  /** Default 24 hours. How long a learned address is remembered. */
  addressMs?: number;
  /** Default 24 hours. */
  notifyMs?: number;
  /** Default 1 minute. How often `tick` reads the firewall back. */
  verifyMs?: number;
  /** Default 1000. */
  auditCap?: number;
  /** Default 10 seconds. */
  runTimeoutMs?: number;
}

export interface FenceOptions extends LeasedOptions {
  /**
   * Pass `() => enforcer.active()`. A device that seems to be a blocked one with a
   * new hardware address is then held until you answer.
   */
  blocked?: () => Proposal[];
  /** Default `off`. `report` asks about a new device. `hold` also cuts it off until you answer. */
  newDevices?: 'off' | 'report' | 'hold';
  /** Devices that are already yours. Required unless `newDevices` is `off`. */
  known?: string[];
  /** Default 64. */
  maxFenced?: number;
  /** Default 128. */
  maxPlaces?: number;
  /** Default 256. */
  maxAddresses?: number;
  /** Default 64. */
  maxWaiting?: number;
  /** Default 4096. */
  maxKnown?: number;
}

export interface DeviceGroup {
  devices: string[];
  /** Groups that these devices may not call. They may still answer. */
  notTo?: string[];
}

export interface GroupsOptions extends LeasedOptions {
  groups?: Record<string, DeviceGroup>;
  /** Default false. Also between devices on one network, when a Linux bridge here joins them. */
  sameNetwork?: boolean;
  /** Default 16. */
  maxGroups?: number;
  /** Default 256. */
  maxDevices?: number;
  /** Default 4096. */
  maxPairs?: number;
}

export interface Groups {
  observe(event: object): void;
  setGroup(name: string, group: DeviceGroup, opts: { by: string }): Promise<{ script: string }>;
  removeGroup(name: string, opts: { by: string }): Promise<{ script: string }>;
  groups(): Record<string, { devices: string[]; notTo: string[] }>;
  start(): Promise<{ script: string }>;
  stop(opts: { by: string }): Promise<void>;
  tick(): void;
  verify(): Promise<VerifyResult>;
  settled(): Promise<void>;
  status(): { dryRun: boolean; started: boolean; working: boolean };
  audit(): FenceAuditEntry[];
}

export interface GatewayReport {
  ok: boolean;
  checks: Array<{ name: string; ok: boolean; message: string }>;
}

export interface FenceNotice {
  ts: number;
  kind:
    | 'new-device'
    | 'new-device-limit'
    | 'outside'
    | 'fence-failed'
    | 'disguise'
    | 'group-call'
    | 'repaired'
    | 'check-failed';
  urgent: boolean;
  dryRun: boolean;
  message: string;
  device: string | null;
}

export interface FenceAuditEntry {
  ts: number;
  event: string;
  device: string | null;
  by: string | null;
  address: string | null;
  dryRun: boolean;
}

export interface FenceCheckpoint {
  v: 1;
  dryRun: boolean;
  known: string[];
  waiting: Array<[string, number, boolean, string | null]>;
  fenced: Array<[string, string, string[], string, number, Array<[string, number]>]>;
}

export interface Fence {
  observe(event: object): void;
  /** Places are addresses, CIDR ranges, names, or `*.name`. */
  allowOnly(device: string, places: string[], opts: { by: string }): Promise<{ script: string }>;
  allowAll(device: string, opts: { by: string }): Promise<{ script: string }>;
  welcome(device: string, opts: { by: string }): Promise<{ script: string }>;
  refuse(device: string, opts: { by: string }): Promise<{ script: string }>;
  start(): Promise<{ script: string }>;
  stop(opts: { by: string }): Promise<void>;
  tick(): void;
  settled(): Promise<void>;
  fenced(): Array<{ device: string; places: string[]; by: string; ts: number }>;
  waiting(): Array<{
    device: string;
    ts: number;
    refused: boolean;
    held: boolean;
    /** The blocked device that this one seems to be. */
    like: string | null;
  }>;
  verify(): Promise<VerifyResult>;
  status(): { dryRun: boolean; started: boolean; newDevices: string; working: boolean };
  audit(): FenceAuditEntry[];
  checkpoint(): FenceCheckpoint;
  restore(data: FenceCheckpoint): void;
}

export class EnforceError extends Error {
  code: string;
}

export const PLAYBOOK: Readonly<
  Record<string, { action: EnforceAction; firstStep: 0 | 1 | 2; auto: boolean }>
>;
export function createEnforcer(opts?: EnforcerOptions): Enforcer;
export function createFence(opts?: FenceOptions): Fence;
export function createGroups(opts?: GroupsOptions): Groups;
/** Test a gateway before real blocking. It changes nothing. */
export function checkGateway(opts: {
  read: ReadFirewall;
  sameNetwork?: boolean;
}): Promise<GatewayReport>;

declare const api: {
  createEnforcer: typeof createEnforcer;
  createFence: typeof createFence;
  createGroups: typeof createGroups;
  checkGateway: typeof checkGateway;
  EnforceError: typeof EnforceError;
  PLAYBOOK: typeof PLAYBOOK;
};
export default api;
