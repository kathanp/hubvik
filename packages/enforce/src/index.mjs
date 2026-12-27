import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const api = require('./index.js');

export const createEnforcer = api.createEnforcer;
export const EnforceError = api.EnforceError;
export const PLAYBOOK = api.PLAYBOOK;
export default api;
