import type { IncomingMessage, ServerResponse } from 'node:http';

/** One message for the owner. `@hubvik/enforce` sends these to `onNotify`. */
export interface OwnerNotice {
  ts: number;
  kind: string;
  urgent: boolean;
  message: string;
  dryRun?: boolean;
  [field: string]: unknown;
}

export interface Channel {
  name: string;
  /** Rejects when the message was not delivered. It is then tried again. */
  send(notice: OwnerNotice): Promise<unknown> | unknown;
}

/**
 * `owner` may do everything. `helper` may undo, confirm, reject, refuse a new device,
 * and send a test alert. `viewer` may only look.
 */
export type OwnerRole = 'owner' | 'helper' | 'viewer';

export interface OwnerPerson {
  /** The name written in the audit log. */
  name: string;
  /** At least 12 characters, and different for each person. */
  password: string;
  role: OwnerRole;
}

export interface OwnerCheckpoint {
  v: 1;
  notices: OwnerNotice[];
  later: OwnerNotice[];
  summaryTs: number;
  history: object;
}

export interface OwnerOptions {
  /** At least 12 characters. */
  password: string;
  channels?: Channel[];
  /** The name written in the audit log. Default `owner`. */
  name?: string;
  /** Family members with their own password. At most 15. */
  people?: OwnerPerson[];
  /**
   * Hours in which only urgent alerts are sent, such as `{ from: 22, to: 7 }`. The
   * others arrive together afterwards. The screen always shows everything.
   */
  quiet?: { from: number; to: number };
  /** The hour of the day, 0 to 23. Default: the clock of this computer. */
  hourOf?: (ts: number) => number;
  /**
   * Default 0, off. Calm messages that follow another one about the same device
   * within this time arrive as one. Urgent ones never wait. It needs `tick`.
   */
  joinMs?: number;
  /** Default 200. */
  maxNotices?: number;
  clock?: () => number;
  /** Waits between tries. Default 1, 10, and 60 seconds. */
  retryMs?: number[];
  sleep?: (ms: number) => Promise<void>;
}

export interface Owner {
  notify(notice: OwnerNotice): void;
  /** Pass this as `onAudit`, for device pages and the weekly summary. */
  record(entry: object): void;
  attach(
    enforcer: object,
    opts?: {
      learner?: object;
      fence?: object;
      nameOf?: (device: string) => string | null | undefined;
    },
  ): void;
  /** Call this from a timer. Sends the weekly summary and alerts that waited. */
  tick(): void;
  /** What to do now, most important first, at most 3. */
  next(): Array<{ text: string; device: string | null; kind: 'check' | 'look' | 'answer' }>;
  /** The last 7 days in plain words. */
  summary(): string;
  checkpoint(): OwnerCheckpoint;
  /** Checks the whole document first, and throws when a row is bad. */
  restore(data: OwnerCheckpoint): void;
  notices(): OwnerNotice[];
  /** The last failure of each channel. */
  problems(): Array<{ name: string; ts: number; error: string }>;
  settled(): Promise<void>;
  handler(req: IncomingMessage, res: ServerResponse): Promise<void>;
  /** Default: port 8787, this computer only. */
  listen(opts?: {
    port?: number;
    host?: string;
    /** The names or addresses other devices type to open the screen. */
    hosts?: string[];
    /** Encrypts the connection. `createCertificate` makes both. */
    tls?: { key: string; cert: string };
  }): Promise<{ port: number; close(): Promise<void> }>;
}

export function createOwner(opts: OwnerOptions): Owner;
/** A key and a self-signed certificate for `listen({ tls })`. Keep `key` private. */
export function createCertificate(opts: {
  /** The names or addresses people type to open the screen. */
  hosts: string[];
  /** Default and upper bound 397. */
  days?: number;
  clock?: () => number;
}): { key: string; cert: string; fingerprint: string; expiresTs: number };
export function phoneChannel(opts: { url: string; token?: string; fetch?: typeof fetch }): Channel;
export function webhookChannel(opts: { url: string; fetch?: typeof fetch }): Channel;
export function emailChannel(opts: {
  host: string;
  /** Default 465. */
  port?: number;
  user: string;
  password: string;
  from: string;
  to: string;
  connect?: (opts: { host: string; port: number; servername: string }) => unknown;
  timeoutMs?: number;
  clock?: () => number;
}): Channel;

declare const api: {
  createOwner: typeof createOwner;
  createCertificate: typeof createCertificate;
  phoneChannel: typeof phoneChannel;
  webhookChannel: typeof webhookChannel;
  emailChannel: typeof emailChannel;
};
export default api;
