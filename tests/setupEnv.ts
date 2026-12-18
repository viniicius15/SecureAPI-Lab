// Executado antes de cada arquivo de teste (setupFiles).
// Garante variáveis de ambiente determinísticas, sem depender do .env.
process.env.NODE_ENV = "test";
process.env.JWT_SECRET = "test-jwt-secret-secureapi-lab";
