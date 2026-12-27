import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const api = require('./index.js');

export const createOwner = api.createOwner;
export const createCertificate = api.createCertificate;
export const phoneChannel = api.phoneChannel;
export const webhookChannel = api.webhookChannel;
export const emailChannel = api.emailChannel;
export default api;
