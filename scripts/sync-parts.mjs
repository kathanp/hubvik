#!/usr/bin/env node
/**
 * hubvik is one npm package. The parts enforce, learn, and owner are edited in the
 * root folder. This copies each src folder, and the root README, into packages/core,
 * where npm packs them. The copies are not in git. Never edit them.
 */
import { copyFileSync, cpSync, realpathSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

/** The root folders that ship inside hubvik, as hubvik/<name>. */
export const PARTS = ['enforce', 'learn', 'owner'];

/**
 * @param {string} [root]
 * @returns {void}
 */
export function syncParts(root = ROOT) {
  const core = join(root, 'packages', 'core');
  for (const part of PARTS) {
    rmSync(join(core, part), { recursive: true, force: true });
    cpSync(join(root, part, 'src'), join(core, part), { recursive: true });
  }
  copyFileSync(join(root, 'README.md'), join(core, 'README.md'));
}

const invoked = process.argv[1];
if (invoked && realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url))) syncParts();
