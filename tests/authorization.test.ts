import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import request from "supertest";

import app from "../src/app.js";
import { fakeStore } from "./helpers/fakeDb.js";

const JWT_SECRET = process.env.JWT_SECRET as string;
const PASSWORD = "SenhaSegura123!";

let adminId: string;
let userId: string;
let otherId: string;
let adminToken: string;
let userToken: string;

beforeAll(async () => {
  fakeStore.reset();
  const hashed = await bcrypt.hash(PASSWORD, 12);

  adminId = fakeStore.add({
    name: "Administrador",
    email: "admin@test.dev",
    password: hashed,
    role: "ADMIN",
  }).id;

  userId = fakeStore.add({
    name: "Usuário Comum",
    email: "user@test.dev",
    password: hashed,
    role: "USER",
  }).id;

  otherId = fakeStore.add({
    name: "Outro Usuário",
    email: "other@test.dev",
    password: hashed,
    role: "USER",
  }).id;

  adminToken = jwt.sign({ sub: adminId, role: "ADMIN" }, JWT_SECRET, {
    expiresIn: "15m",
  });
  userToken = jwt.sign({ sub: userId, role: "USER" }, JWT_SECRET, {
    expiresIn: "15m",
  });
});

describe("GET /users (restrito a ADMIN)", () => {
  it("permite que ADMIN liste todos os usuários", async () => {
    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.users)).toBe(true);
    expect(res.body.users).toHaveLength(3);
    res.body.users.forEach((user: Record<string, unknown>) => {
      expect(user).not.toHaveProperty("password");
    });
  });

  it("bloqueia USER com 403", async () => {
    const res = await request(app)
      .get("/users")
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(403);
    expect(res.body.message).toBe(
      "Você não tem permissão para realizar esta ação."
    );
  });

  it("bloqueia requisição sem token com 401", async () => {
    const res = await request(app).get("/users");

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token de autenticação não fornecido.");
  });
});

describe("GET /users/:id (próprio perfil ou ADMIN)", () => {
  it("permite que USER acesse o próprio perfil", async () => {
    const res = await request(app)
      .get(`/users/${userId}`)
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ id: userId });
    expect(res.body.user).not.toHaveProperty("password");
  });

  it("bloqueia USER de acessar o perfil de outro usuário com 403", async () => {
    const res = await request(app)
      .get(`/users/${otherId}`)
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(403);
    expect(res.body.message).toBe("Você só pode acessar sua própria conta.");
  });

  it("permite que ADMIN acesse qualquer perfil", async () => {
    const res = await request(app)
      .get(`/users/${userId}`)
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ id: userId });
  });

  it("retorna 404 para um id inexistente (ADMIN)", async () => {
    const res = await request(app)
      .get("/users/00000000-0000-0000-0000-000000000000")
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(404);
    expect(res.body.message).toBe("Usuário não encontrado.");
  });
});

describe("PATCH /users/:id", () => {
  it("permite que USER atualize o próprio perfil", async () => {
    const res = await request(app)
      .patch(`/users/${userId}`)
      .set("Authorization", `Bearer ${userToken}`)
      .send({ name: "Nome Atualizado" });

    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ id: userId, name: "Nome Atualizado" });
    expect(res.body.user).not.toHaveProperty("password");
  });

  it("bloqueia USER de atualizar o perfil de outro usuário com 403", async () => {
    const res = await request(app)
      .patch(`/users/${otherId}`)
      .set("Authorization", `Bearer ${userToken}`)
      .send({ name: "Invasão" });

    expect(res.status).toBe(403);
    expect(res.body.message).toBe("Você só pode acessar sua própria conta.");
  });
});

describe("DELETE /users/:id", () => {
  it("bloqueia USER de excluir outro usuário com 403", async () => {
    const res = await request(app)
      .delete(`/users/${otherId}`)
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(403);
    expect(res.body.message).toBe("Você só pode acessar sua própria conta.");
  });

  it("permite que ADMIN exclua um usuário", async () => {
    const res = await request(app)
      .delete(`/users/${otherId}`)
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(res.body.message).toBe("Usuário excluído com sucesso.");
  });
});
