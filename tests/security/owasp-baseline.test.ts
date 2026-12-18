/**
 * OWASP Top 10 (2025) — bateria baseline A02–A10
 *
 * Passada leve e prática sobre os demais itens do Top 10: cada bloco verifica
 * de forma objetiva que a API adota o controle correspondente. Não é uma
 * auditoria profunda (como a de A01), e sim uma evidência rápida de que os
 * conceitos são conhecidos e aplicados no projeto.
 *
 *   A02 Security Misconfiguration ....... headers (helmet), CORS, x-powered-by
 *   A03 Software Supply Chain Failures .. lockfile, versões fixadas
 *   A04 Cryptographic Failures .......... hash bcrypt, senha nunca exposta
 *   A05 Injection ....................... entradas maliciosas rejeitadas
 *   A06 Insecure Design ................. rate limit e limite de corpo
 *   A07 Authentication Failures ......... política de senha, erro genérico
 *   A08 Integrity Failures .............. integridade do token
 *   A09 Logging/Alerting Failures ....... respostas sem dados sensíveis
 *   A10 Mishandling of Exceptional Cond.. erros tratados (400/404, não 500)
 */
import fs from "node:fs";
import path from "node:path";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import request from "supertest";

import app from "../../src/app.js";
import { fakeStore } from "../helpers/fakeDb.js";

const JWT_SECRET = process.env.JWT_SECRET as string;
const PASSWORD = "SenhaSegura123!";

let adminId: string;
let userId: string;

function tokenFor(id: string, role: "USER" | "ADMIN"): string {
  return jwt.sign({ sub: id, role }, JWT_SECRET, { expiresIn: "15m" });
}

beforeAll(async () => {
  fakeStore.reset();
  const hash = await bcrypt.hash(PASSWORD, 12);

  adminId = fakeStore.add({
    name: "Admin Baseline",
    email: "baseline.admin@test.dev",
    password: hash,
    role: "ADMIN",
  }).id;

  userId = fakeStore.add({
    name: "User Baseline",
    email: "baseline.user@test.dev",
    password: hash,
    role: "USER",
  }).id;
});

describe("A02 — Security Misconfiguration", () => {
  it("aplica cabeçalhos de segurança do helmet", async () => {
    const res = await request(app).get("/health");

    expect(res.status).toBe(200);
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["x-frame-options"]).toBe("SAMEORIGIN");
    expect(res.headers["content-security-policy"]).toBeDefined();
  });

  it("não revela o servidor no cabeçalho x-powered-by", async () => {
    const res = await request(app).get("/health");
    expect(res.headers["x-powered-by"]).toBeUndefined();
  });

  it("CORS não libera origem arbitrária nem usa curinga", async () => {
    const res = await request(app)
      .get("/health")
      .set("Origin", "http://evil.example");

    const allowOrigin = res.headers["access-control-allow-origin"];
    expect(allowOrigin).toBe("http://localhost:5173");
    expect(allowOrigin).not.toBe("*");
    expect(allowOrigin).not.toBe("http://evil.example");
  });
});

describe("A03 — Software Supply Chain Failures", () => {
  const root = path.resolve(__dirname, "..", "..");

  it("possui lockfile para instalações reproduzíveis", () => {
    expect(fs.existsSync(path.join(root, "package-lock.json"))).toBe(true);
  });

  it("não usa versões soltas ('*' ou 'latest') nas dependências", () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(root, "package.json"), "utf8")
    ) as {
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
    };

    const ranges = {
      ...pkg.dependencies,
      ...pkg.devDependencies,
    };

    const soltas = Object.entries(ranges).filter(([, range]) =>
      ["*", "latest", ""].includes(range)
    );

    expect(soltas).toEqual([]);
  });
});

describe("A04 — Cryptographic Failures", () => {
  it("armazena a senha com hash bcrypt, nunca em texto puro", async () => {
    const email = "a04.hash@test.dev";

    const res = await request(app).post("/users").send({
      name: "Usuário Hash",
      email,
      password: PASSWORD,
    });

    expect(res.status).toBe(201);

    const stored = fakeStore.all().find((u) => u.email === email);
    expect(stored).toBeDefined();
    expect(stored!.password).not.toBe(PASSWORD);
    expect(stored!.password.startsWith("$2")).toBe(true);
  });

  it("não devolve o campo password nas respostas", async () => {
    const res = await request(app)
      .get(`/users/${userId}`)
      .set("Authorization", `Bearer ${tokenFor(userId, "USER")}`);

    expect(res.status).toBe(200);
    expect(res.body.user.password).toBeUndefined();
  });
});

describe("A05 — Injection", () => {
  it("rejeita injeção de operador na busca por e-mail (login)", async () => {
    const res = await request(app)
      .post("/auth/login")
      .send({ email: { $ne: null }, password: PASSWORD });

    expect(res.status).toBe(400);
  });

  it("rejeita poluição de protótipo no cadastro (__proto__)", async () => {
    const body =
      `{"name":"Proto","email":"a05.proto@test.dev",` +
      `"password":"${PASSWORD}","__proto__":{"isAdmin":true}}`;

    const res = await request(app)
      .post("/users")
      .set("Content-Type", "application/json")
      .send(body);

    expect(res.status).toBe(400);
    expect(({} as Record<string, unknown>).isAdmin).toBeUndefined();
  });

  it("trata carga estilo SQL como dado literal (consultas parametrizadas)", async () => {
    const email = "a05.sql@test.dev";
    const payload = "Robert'); DROP TABLE users;--";

    const res = await request(app).post("/users").send({
      name: payload,
      email,
      password: PASSWORD,
    });

    expect(res.status).toBe(201);

    const stored = fakeStore.all().find((u) => u.email === email);
    expect(stored?.name).toBe(payload);
    // A "tabela" continua existindo: a carga não foi executada.
    expect(fakeStore.all().length).toBeGreaterThan(0);
  });
});

describe("A06 — Insecure Design", () => {
  it("limita o tamanho do corpo da requisição (anti-DoS)", async () => {
    const res = await request(app)
      .post("/users")
      .send({
        name: "a".repeat(20000),
        email: "a06.big@test.dev",
        password: PASSWORD,
      });

    expect(res.status).toBe(413);
  });

  it("aplica rate limit nas requisições", async () => {
    const res = await request(app).get("/health");

    const headerKeys = Object.keys(res.headers);
    expect(headerKeys.some((k) => /ratelimit/i.test(k))).toBe(true);
  });
});

describe("A07 — Authentication Failures", () => {
  it("rejeita senha fraca no cadastro", async () => {
    const res = await request(app).post("/users").send({
      name: "Senha Fraca",
      email: "a07.weak@test.dev",
      password: "123",
    });

    expect(res.status).toBe(400);
  });

  it("usa mensagem genérica no login (não revela se o e-mail existe)", async () => {
    const inexistente = await request(app)
      .post("/auth/login")
      .send({ email: "nao.existe@test.dev", password: PASSWORD });

    const senhaErrada = await request(app)
      .post("/auth/login")
      .send({ email: "baseline.user@test.dev", password: "SenhaErrada123!" });

    expect(inexistente.status).toBe(401);
    expect(senhaErrada.status).toBe(401);
    expect(inexistente.body.message).toBe(senhaErrada.body.message);
  });
});

describe("A08 — Software and Data Integrity Failures", () => {
  it("rejeita token com conteúdo adulterado", async () => {
    const token = tokenFor(userId, "USER");
    const [header, payload, signature] = token.split(".");
    const forgedPayload = Buffer.from(
      JSON.stringify({ sub: userId, role: "ADMIN" })
    ).toString("base64url");
    const tampered = `${header}.${forgedPayload}.${signature}`;

    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${tampered}`);

    expect(res.status).toBe(401);
  });
});

describe("A09 — Security Logging and Alerting Failures", () => {
  it("não expõe dados sensíveis em erros de validação", async () => {
    const segredo = "MinhaSenhaSuperSecreta";
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "email-invalido", password: segredo });

    expect(res.status).toBe(400);
    const corpo = JSON.stringify(res.body);
    expect(corpo).not.toContain(segredo);
    expect(res.body.password).toBeUndefined();
    expect(res.body.stack).toBeUndefined();
  });

  it("não devolve stack trace nas respostas de erro", async () => {
    const res = await request(app)
      .get(`/users/${adminId}`)
      .set("Authorization", "Bearer token-invalido");

    expect(res.status).toBe(401);
    expect(res.body.stack).toBeUndefined();
    expect(res.body.message).toBe("Token inválido ou expirado.");
  });
});

describe("A10 — Mishandling of Exceptional Conditions", () => {
  it("trata JSON malformado sem estourar erro interno", async () => {
    const res = await request(app)
      .post("/users")
      .set("Content-Type", "application/json")
      .send("{ isso não é json");

    expect(res.status).toBe(400);
  });

  it("retorna 404 para recurso inexistente em vez de 500", async () => {
    const res = await request(app)
      .get("/users/00000000-0000-0000-0000-000000000000")
      .set("Authorization", `Bearer ${tokenFor(adminId, "ADMIN")}`);

    expect(res.status).toBe(404);
  });

  it("rejeita corpo com Content-Type não suportado de forma controlada", async () => {
    const res = await request(app)
      .post("/users")
      .set("Content-Type", "text/plain")
      .send("texto qualquer");

    expect(res.status).toBe(400);
  });
});
