import js from '@eslint/js';
import globals from 'globals';

export default [
  {
    ignores: [
      'node_modules/**',
      'coverage/**',
      'cursor-kit/**',
      'eval/data/**',
      'packages/core/{enforce,learn,owner}/**',
    ],
  },
  js.configs.recommended,
  {
    files: ['**/*.js'],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'commonjs',
      globals: {
        ...globals.node,
      },
    },
  },
  {
    files: ['**/*.mjs'],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: {
        ...globals.node,
      },
    },
  },
  {
    files: ['{packages/*,enforce,learn,owner}/src/**/*.{js,mjs}'],
    rules: {
      ...js.configs.recommended.rules,
      'no-console': 'error',
    },
  },
];
