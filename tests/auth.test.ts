import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import request from "supertest";

import app from "../src/app.js";
import { fakeStore } from "./helpers/fakeDb.js";

const JWT_SECRET = process.env.JWT_SECRET as string;

const EMAIL = "user.auth@test.dev";
const PASSWORD = "SenhaSegura123!";

let userId: string;

function signToken(
  payload: Record<string, unknown>,
  options: jwt.SignOptions = {}
): string {
  return jwt.sign(payload, JWT_SECRET, options);
}

beforeAll(async () => {
  fakeStore.reset();
  const hashed = await bcrypt.hash(PASSWORD, 12);

  const created = fakeStore.add({
    name: "Usuário Auth",
    email: EMAIL,
    password: hashed,
    role: "USER",
  });

  userId = created.id;
});

describe("POST /auth/login", () => {
  it("autentica com credenciais corretas e devolve um token", async () => {
    const res = await request(app)
      .post("/auth/login")
      .send({ email: EMAIL, password: PASSWORD });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      message: "Login realizado com sucesso.",
      tokenType: "Bearer",
      expiresIn: "15m",
    });
    expect(typeof res.body.token).toBe("string");
    expect(res.body.user).toMatchObject({ id: userId, email: EMAIL, role: "USER" });
    expect(res.body.user).not.toHaveProperty("password");
  });

  it("retorna 401 quando a senha está incorreta", async () => {
    const res = await request(app)
      .post("/auth/login")
      .send({ email: EMAIL, password: "SenhaErrada123!" });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ message: "E-mail ou senha incorretos." });
  });

  it("retorna 401 quando o e-mail não está cadastrado", async () => {
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "naoexiste@test.dev", password: PASSWORD });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ message: "E-mail ou senha incorretos." });
  });

  it("retorna 400 quando o corpo da requisição é inválido", async () => {
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "email-invalido", password: "" });

    expect(res.status).toBe(400);
    expect(res.body.message).toBe("Dados inválidos.");
  });
});

describe("GET /auth/me (validação de token)", () => {
  it("retorna 200 com um token válido", async () => {
    const token = signToken({ sub: userId, role: "USER" }, { expiresIn: "15m" });

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Bearer ${token}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toMatchObject({ id: userId, email: EMAIL });
    expect(res.body.user).not.toHaveProperty("password");
  });

  it("retorna 401 quando o cabeçalho Authorization está ausente", async () => {
    const res = await request(app).get("/auth/me");

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token de autenticação não fornecido.");
  });

  it("retorna 401 quando o esquema não é Bearer", async () => {
    const token = signToken({ sub: userId, role: "USER" }, { expiresIn: "15m" });

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Token ${token}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token de autenticação não fornecido.");
  });

  it("retorna 401 para token malformado", async () => {
    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", "Bearer abc.def.ghi");

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token inválido ou expirado.");
  });

  it("retorna 401 para token assinado com outro segredo", async () => {
    const forged = jwt.sign({ sub: userId, role: "ADMIN" }, "segredo-errado");

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Bearer ${forged}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token inválido ou expirado.");
  });

  it("retorna 401 para token expirado", async () => {
    const expired = jwt.sign(
      {
        sub: userId,
        role: "USER",
        exp: Math.floor(Date.now() / 1000) - 60,
      },
      JWT_SECRET
    );

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Bearer ${expired}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token inválido ou expirado.");
  });

  it("retorna 401 quando o token possui role desconhecida", async () => {
    const token = signToken({ sub: userId, role: "SUPERADMIN" }, { expiresIn: "15m" });

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Bearer ${token}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token inválido.");
  });

  it("retorna 401 quando o token não possui 'sub'", async () => {
    const token = signToken({ role: "USER" }, { expiresIn: "15m" });

    const res = await request(app)
      .get("/auth/me")
      .set("Authorization", `Bearer ${token}`);

    expect(res.status).toBe(401);
    expect(res.body.message).toBe("Token inválido.");
  });
});
