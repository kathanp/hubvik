import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const api = require('./index.js');

export const createEnforcer = api.createEnforcer;
export const createFence = api.createFence;
export const createGroups = api.createGroups;
export const checkGateway = api.checkGateway;
export const EnforceError = api.EnforceError;
export const PLAYBOOK = api.PLAYBOOK;
export default api;
