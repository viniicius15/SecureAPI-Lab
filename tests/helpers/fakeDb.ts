// Stub em memória do módulo `src/prisma/db.ts`.
// Reproduz apenas a superfície da API usada pelos serviços
// (db.orm.public.User.where().first(), .create(), .limit().all(), etc.),
// permitindo testar a API HTTP sem um banco PostgreSQL real.
import { randomUUID } from "node:crypto";

export type FakeRole = "USER" | "ADMIN";

export interface FakeUserRecord {
  id: string;
  name: string;
  email: string;
  password: string;
  role: FakeRole;
  createdAt: Date;
  updatedAt: Date;
}

type Criteria = Record<string, unknown>;

const users = new Map<string, FakeUserRecord>();

function matches(record: FakeUserRecord, criteria: Criteria): boolean {
  return Object.entries(criteria).every(
    ([key, value]) => (record as unknown as Record<string, unknown>)[key] === value
  );
}

function findOne(criteria: Criteria): FakeUserRecord | undefined {
  return [...users.values()].find((record) => matches(record, criteria));
}

function clone(record: FakeUserRecord): FakeUserRecord {
  return { ...record };
}

const User = {
  where(criteria: Criteria) {
    return {
      async first() {
        const found = findOne(criteria);
        return found ? clone(found) : null;
      },
      async update(changes: Partial<FakeUserRecord>) {
        const found = findOne(criteria);
        if (!found) return null;
        Object.assign(found, changes, { updatedAt: new Date() });
        return clone(found);
      },
      async delete() {
        const found = findOne(criteria);
        if (!found) return null;
        users.delete(found.id);
        return clone(found);
      },
    };
  },
  async create(data: {
    name: string;
    email: string;
    password: string;
    role?: FakeRole;
  }) {
    const now = new Date();
    const record: FakeUserRecord = {
      id: randomUUID(),
      name: data.name,
      email: data.email,
      password: data.password,
      role: data.role ?? "USER",
      createdAt: now,
      updatedAt: now,
    };
    users.set(record.id, record);
    return clone(record);
  },
  limit(count: number) {
    return {
      async all() {
        return [...users.values()].slice(0, count).map(clone);
      },
    };
  },
};

export const db = {
  orm: {
    public: {
      User,
    },
  },
};

// API auxiliar para os testes prepararem e inspecionarem o "banco".
export const fakeStore = {
  reset() {
    users.clear();
  },
  add(user: {
    name?: string;
    email: string;
    password: string;
    role?: FakeRole;
    id?: string;
  }): FakeUserRecord {
    const now = new Date();
    const record: FakeUserRecord = {
      id: user.id ?? randomUUID(),
      name: user.name ?? "Usuário de Teste",
      email: user.email,
      password: user.password,
      role: user.role ?? "USER",
      createdAt: now,
      updatedAt: now,
    };
    users.set(record.id, record);
    return clone(record);
  },
  all(): FakeUserRecord[] {
    return [...users.values()].map(clone);
  },
  // Altera um registro existente (ex.: rebaixar o papel de um usuário).
  update(id: string, changes: Partial<FakeUserRecord>): FakeUserRecord | null {
    const found = users.get(id);
    if (!found) return null;
    Object.assign(found, changes, { updatedAt: new Date() });
    return clone(found);
  },
  // Remove um registro (ex.: excluir a conta de um usuário).
  remove(id: string): boolean {
    return users.delete(id);
  },
};
