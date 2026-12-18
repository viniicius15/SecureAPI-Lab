/**
 * OWASP A01 — Broken Access Control
 *
 * Bateria de ataques controlados contra o RBAC da API.
 * Cada teste representa uma tentativa real de contornar as proteções:
 * - IDOR (acessar recurso de outro usuário)
 * - Escalonamento vertical de privilégio
 * - Mass assignment / autopromoção no cadastro
 * - Falsificação e manipulação de token (assinatura, alg:none)
 * - Reuso de token após a conta ser excluída ou rebaixada (autorização obsoleta)
 */
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import request from "supertest";

import app from "../../src/app.js";
import { fakeStore } from "../helpers/fakeDb.js";

const JWT_SECRET = process.env.JWT_SECRET as string;
const PASSWORD = "SenhaSegura123!";

let victimId: string;
let attackerId: string;

function tokenFor(id: string, role: "USER" | "ADMIN"): string {
  return jwt.sign({ sub: id, role }, JWT_SECRET, { expiresIn: "15m" });
}

beforeAll(async () => {
  fakeStore.reset();
  const hash = await bcrypt.hash(PASSWORD, 12);

  fakeStore.add({
    name: "Administrador",
    email: "a01.admin@test.dev",
    password: hash,
    role: "ADMIN",
  });

  victimId = fakeStore.add({
    name: "Vítima",
    email: "a01.victim@test.dev",
    password: hash,
    role: "USER",
  }).id;

  attackerId = fakeStore.add({
    name: "Atacante",
    email: "a01.attacker@test.dev",
    password: hash,
    role: "USER",
  }).id;
});

describe("A01 — acessos indevidos que DEVEM ser bloqueados", () => {
  it("USER não consegue ler o perfil de outro usuário (IDOR)", async () => {
    const res = await request(app)
      .get(`/users/${victimId}`)
      .set("Authorization", `Bearer ${tokenFor(attackerId, "USER")}`);

    expect(res.status).toBe(403);
    expect(res.body.message).toBe("Você só pode acessar sua própria conta.");
  });

  it("USER não consegue alterar o perfil de outro usuário (IDOR)", async () => {
    const res = await request(app)
      .patch(`/users/${victimId}`)
      .set("Authorization", `Bearer ${tokenFor(attackerId, "USER")}`)
      .send({ name: "Conta Invadida" });

    expect(res.status).toBe(403);
  });

  it("USER não consegue excluir outro usuário (IDOR)", async () => {
    const res = await request(app)
      .delete(`/users/${victimId}`)
      .set("Authorization", `Bearer ${tokenFor(attackerId, "USER")}`);

    expect(res.status).toBe(403);
  });

  it("USER não consegue listar todos os usuários (escalonamento vertical)", async () => {
    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${tokenFor(attackerId, "USER")}`);

    expect(res.status).toBe(403);
  });

  it("cadastro não permite autopromoção para ADMIN (mass assignment)", async () => {
    const res = await request(app).post("/users").send({
      name: "Usuário Malicioso",
      email: "a01.escalation@test.dev",
      password: PASSWORD,
      role: "ADMIN",
    });

    // Campo desconhecido é rejeitado pelo schema (.strict()).
    expect(res.status).toBe(400);
    expect(fakeStore.all().find((u) => u.email === "a01.escalation@test.dev")).toBeUndefined();
  });

  it("token com assinatura inválida é rejeitado", async () => {
    const forged = jwt.sign({ sub: attackerId, role: "ADMIN" }, "segredo-errado");

    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${forged}`);

    expect(res.status).toBe(401);
  });

  it("token com algoritmo 'none' é rejeitado", async () => {
    const header = Buffer.from(
      JSON.stringify({ alg: "none", typ: "JWT" })
    ).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({ sub: attackerId, role: "ADMIN" })
    ).toString("base64url");
    const noneToken = `${header}.${payload}.`;

    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${noneToken}`);

    expect(res.status).toBe(401);
  });
});

describe("A01 — autorização obsoleta (token não deve sobreviver a mudanças de estado)", () => {
  it("token de ADMIN deixa de funcionar após a conta ser excluída", async () => {
    const temp = fakeStore.add({
      name: "Admin Temporário",
      email: "a01.deleted@test.dev",
      password: "hash-irrelevante",
      role: "ADMIN",
    });
    const token = tokenFor(temp.id, "ADMIN");

    fakeStore.remove(temp.id); // conta excluída no banco

    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${token}`);

    expect(res.status).toBe(401);
  });

  it("privilégio é reavaliado: ADMIN rebaixado para USER perde o acesso", async () => {
    const temp = fakeStore.add({
      name: "Admin Rebaixado",
      email: "a01.demoted@test.dev",
      password: "hash-irrelevante",
      role: "ADMIN",
    });
    const token = tokenFor(temp.id, "ADMIN");

    fakeStore.update(temp.id, { role: "USER" }); // rebaixado no banco

    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${token}`);

    expect(res.status).toBe(403);
  });
});
