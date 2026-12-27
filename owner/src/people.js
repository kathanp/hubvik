'use strict';

const { createHash, timingSafeEqual } = require('node:crypto');

/** What a helper may do: correct a mistake and answer a question. */
const HELPER = new Set(['undo', 'confirm', 'deny', 'reject', 'refuse', 'test']);
const ROLES = new Set(['owner', 'helper', 'viewer']);
const MAX_PEOPLE = 16;

/**
 * Who may open the screen. A password finds the person, so nobody types a name.
 */
class People {
  /**
   * @param {{ name: string, password: string, role: string }[]} list
   */
  constructor(list) {
    if (list.length > MAX_PEOPLE) throw new TypeError('at most 16 people can sign in');
    /** @type {{ name: string, role: string, password: Buffer }[]} */
    this.list = [];
    for (const row of list) {
      if (!row || typeof row.password !== 'string' || row.password.length < 12) {
        throw new TypeError('password must have at least 12 characters');
      }
      if (typeof row.name !== 'string' || !row.name.trim() || row.name.length > 64) {
        throw new TypeError('name must be 1 to 64 characters');
      }
      if (!ROLES.has(row.role)) throw new TypeError("role must be 'owner', 'helper', or 'viewer'");
      const password = digest(row.password);
      if (this.list.some((other) => other.name === row.name)) {
        throw new TypeError('two people have the same name');
      }
      if (this.list.some((other) => same(other.password, password))) {
        throw new TypeError('two people have the same password');
      }
      this.list.push({ name: row.name, role: row.role, password });
    }
  }

  /**
   * @param {string} password
   * @returns {{ name: string, role: string } | null}
   */
  find(password) {
    const given = digest(password);
    let found = null;
    // Every row is compared, so the time does not say who exists.
    for (const row of this.list) if (same(row.password, given)) found = row;
    return found && { name: found.name, role: found.role };
  }
}

/**
 * @param {string} role
 * @param {string} action
 * @returns {boolean}
 */
function may(role, action) {
  return role === 'owner' || (role === 'helper' && HELPER.has(action));
}

/**
 * @param {string} value
 * @returns {Buffer}
 */
function digest(value) {
  return createHash('sha256').update(value).digest();
}

/**
 * @param {Buffer} a
 * @param {Buffer} b
 * @returns {boolean}
 */
function same(a, b) {
  return timingSafeEqual(a, b);
}

module.exports = { People, may, digest, same };
