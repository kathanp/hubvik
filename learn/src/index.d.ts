export interface LearnerOptions {
  clock?: () => number;
  /**
   * Called once when a detector starts to be wrong too often. Pass
   * `(id) => enforcer.askFirst(id, { by: 'learner' })`.
   */
  onAskFirst?: (detector: string) => void;
  /**
   * Called when a detector is wrong too often for one device. Pass
   * `(id, device) => enforcer.askFirst(id, { by: 'learner', device })`. With this, a
   * detector must be wrong for two devices before it asks first for all of them.
   */
  onAskFirstFor?: (detector: string, device: string) => void;
  /** Told about something odd, for example `owner.notify`. Nothing is blocked. */
  onUnusual?: (notice: UnusualNotice) => void;
  nameOf?: (device: string) => string | null | undefined;
  /** What a device is, such as `camera`. Devices of one kind are compared. */
  kindOf?: (device: string) => string | null | undefined;
  /** The hour of the day, 0 to 23. Default: the clock of this computer. */
  hourOf?: (ts: number) => number;
  /** Default 5. How many times the highest of the last 14 days is unusual. */
  amountFactor?: number;
  /** Default 3. How many times more than the week before is growth. */
  growthFactor?: number;
  /** Default 10000000. A day with less data than this is never unusual. */
  minBytes?: number;
  /** Default 7. Days of practice before the readiness report can say yes. */
  readyDays?: number;
  /** Default 2. Wrong blocks before a detector can lose automatic blocking. */
  minWrong?: number;
  /** Default 0.2. The share of wrong answers at which it does. */
  maxWrongShare?: number;
  /** Default 3. Different days before a place counts as normal. */
  minDays?: number;
  /** Default 7. Days of watching before a suggestion is ready. */
  learnDays?: number;
  /** Default 24 hours. How far a clear attack reaches back and forward. */
  distrustMs?: number;
  /** Default 512. */
  maxDevices?: number;
  /** Default 256 for each device. */
  maxPlaces?: number;
}

export interface DetectorScore {
  detector: string;
  right: number;
  wrong: number;
  /** Blocks that nobody answered. They do not change the score. */
  unanswered: number;
  /** 0 to 1. A detector with no answer has 0.5. */
  trust: number;
  askFirst: boolean;
}

export interface PlaceSuggestion {
  device: string;
  ready: boolean;
  why: '' | 'still-learning' | 'attacked-recently' | 'too-many-places' | 'no-regular-place';
  places: string[];
  /** Seen on too few days. */
  ignored: string[];
}

export interface UnusualNotice {
  ts: number;
  kind: 'unusual';
  urgent: false;
  device: string;
  reason: 'amount' | 'hour' | 'growth' | 'twin' | 'several';
  /** It contains device text, so escape it before HTML. */
  message: string;
}

export interface DeviceHabits {
  device: string;
  /** True after `learnDays` full days with traffic. */
  ready: boolean;
  /** Full days with traffic. */
  days: number;
  /** The middle and the highest of the last 14 days. */
  usualBytes: number;
  mostBytes: number;
  todayBytes: number;
  /** Hours of the day at which it was ever active. */
  hours: number[];
}

export interface OddDevice {
  kind: string;
  device: string;
  why: 'places' | 'amount';
  /** Names that only this device contacts. */
  places: string[];
  /** How many others it was compared with. */
  compared: number;
}

export interface ReadinessReport {
  ready: boolean;
  verdict: 'not-started' | 'too-early' | 'answer-first' | 'mistakes' | 'ready';
  /** Days of practice on which traffic was seen. */
  days: number;
  needDays: number;
  /** Blocks that would have happened. At most the last 1000 blocks are remembered. */
  blocks: number;
  right: number;
  wrong: number;
  unanswered: number;
  slowed: number;
  message: string;
}

export interface UnansweredBlock {
  id: string;
  device: string;
  reasons: string[];
  ts: number;
  practice: boolean;
}

export interface LearnerCheckpoint {
  v: 1;
  blocks: Array<[string, string, string[], number, boolean, boolean | null]>;
  votes: Array<[string, boolean]>;
  counts: Array<[string, number, number, number]>;
  devices: Array<[string, number, number, boolean, Array<[string, number, number, number]>]>;
  habits: Array<[string, number[], number, number, number, number[]]>;
  practice: [number | null, number, number, number];
}

export interface Learner {
  onAudit(entry: object): void;
  onAnomaly(anomaly: object): void;
  observe(event: object): void;
  confirm(id: string, opts: { by: string }): void;
  /** The block was a mistake. It works after the block ended too. */
  deny(id: string, opts: { by: string }): void;
  unanswered(): UnansweredBlock[];
  readiness(): ReadinessReport;
  habits(device: string): DeviceHabits | null;
  twins(): OddDevice[];
  /** Call this from a timer. Once a day it compares devices of one kind. */
  tick(): void;
  scores(): DetectorScore[];
  askFirst(): string[];
  askFirstFor(): Array<{ detector: string; device: string }>;
  /** Different small signs in the last 24 hours. `several` is true from 3 on. */
  clues(device: string): { device: string; signs: string[]; several: boolean };
  places(device: string): PlaceSuggestion | null;
  devices(): string[];
  checkpoint(): LearnerCheckpoint;
  restore(data: LearnerCheckpoint): void;
}

export class LearnError extends Error {
  code: string;
}

export function createLearner(opts?: LearnerOptions): Learner;

declare const api: { createLearner: typeof createLearner; LearnError: typeof LearnError };
export default api;
