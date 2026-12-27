'use strict';

const RETRY_MS = Object.freeze([1_000, 10_000, 60_000]);

/**
 * Sends each notice to every channel. A channel that is down does not hold up
 * the others. Urgent notices go first, and a full queue drops the oldest
 * notice that is not urgent.
 */
class Alerts {
  /**
   * @param {{ channels: any[], maxQueue: number, retryMs?: number[], sleep?: (ms: number) => Promise<void>, onFail: (name: string, err: any) => void }} opts
   */
  constructor(opts) {
    this._maxQueue = opts.maxQueue;
    this._retryMs = opts.retryMs || RETRY_MS;
    this._sleep = opts.sleep || wait;
    this._onFail = opts.onFail;
    this._lines = opts.channels.map((channel) => ({
      channel,
      queue: /** @type {any[]} */ ([]),
      work: /** @type {Promise<void> | null} */ (null),
    }));
  }

  /**
   * @param {any} notice
   * @returns {void}
   */
  send(notice) {
    for (const line of this._lines) {
      if (line.queue.length >= this._maxQueue) {
        const calm = line.queue.findIndex((row) => !row.urgent);
        line.queue.splice(Math.max(calm, 0), 1);
        this._onFail(line.channel.name, new Error('too many alerts were waiting'));
      }
      line.queue.push(notice);
      if (!line.work) {
        line.work = this._drain(line).finally(() => {
          line.work = null;
        });
      }
    }
  }

  /**
   * Send one message by every channel now, one try each, and say what worked.
   * @param {any} notice
   * @returns {Promise<{ name: string, ok: boolean }[]>}
   */
  async test(notice) {
    return Promise.all(
      this._lines.map(async ({ channel }) => {
        try {
          await channel.send(notice);
          return { name: String(channel.name), ok: true };
        } catch (err) {
          this._onFail(channel.name, err);
          return { name: String(channel.name), ok: false };
        }
      }),
    );
  }

  /** Resolves when every queue is empty. */
  async settled() {
    await Promise.all(this._lines.map((line) => line.work));
  }

  /**
   * @param {any} line
   * @returns {Promise<void>}
   */
  async _drain(line) {
    // Start on a later turn, so a slow channel never delays the firewall.
    await null;
    while (line.queue.length > 0) {
      const urgent = line.queue.findIndex((/** @type {any} */ row) => row.urgent);
      const [notice] = line.queue.splice(Math.max(urgent, 0), 1);
      await this._deliver(line.channel, notice);
    }
  }

  /**
   * @param {any} channel
   * @param {any} notice
   * @returns {Promise<void>}
   */
  async _deliver(channel, notice) {
    for (let attempt = 0; ; attempt += 1) {
      try {
        await channel.send(notice);
        return;
      } catch (err) {
        if (attempt >= this._retryMs.length) {
          this._onFail(channel.name, err);
          return;
        }
      }
      await this._sleep(this._retryMs[attempt]);
    }
  }
}

/**
 * @param {number} ms
 * @returns {Promise<void>}
 */
function wait(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms).unref();
  });
}

module.exports = { Alerts };
