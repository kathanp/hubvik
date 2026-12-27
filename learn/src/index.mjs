import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const api = require('./index.js');

export const createLearner = api.createLearner;
export const LearnError = api.LearnError;
export default api;
