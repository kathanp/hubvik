/**
 * The folders of every package: each one in packages/, and the ones in the root
 * folder that package.json lists by name.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * @param {string} root
 * @returns {string[]} paths relative to the root, sorted
 */
export function packageDirs(root) {
  const { workspaces } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  /** @type {string[]} */
  const dirs = [];
  for (const entry of workspaces) {
    if (!entry.endsWith('/*')) dirs.push(entry);
    else
      for (const name of readdirSync(join(root, entry.slice(0, -2))))
        dirs.push(`${entry.slice(0, -1)}${name}`);
  }
  return dirs.filter((dir) => existsSync(join(root, dir, 'package.json'))).sort();
}
