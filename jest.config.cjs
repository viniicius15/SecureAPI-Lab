/** @type {import('jest').Config} */
module.exports = {
  testEnvironment: "node",
  roots: ["<rootDir>/tests"],
  testMatch: ["**/*.test.ts"],
  setupFiles: ["<rootDir>/tests/setupEnv.ts"],
  // Redireciona o módulo de persistência (Prisma) para um stub em memória,
  // mantendo os testes independentes de um banco PostgreSQL real.
  moduleNameMapper: {
    "^.*prisma/db\\.js$": "<rootDir>/tests/helpers/fakeDb.ts",
    // Remove a extensão .js dos imports relativos (padrão NodeNext/ESM).
    "^(\\.{1,2}/.*)\\.js$": "$1",
  },
  transform: {
    "^.+\\.(t|j)sx?$": [
      "@swc/jest",
      {
        jsc: {
          parser: { syntax: "typescript" },
          target: "es2022",
        },
        module: { type: "commonjs" },
      },
    ],
  },
  clearMocks: true,
  testTimeout: 20000,
};
