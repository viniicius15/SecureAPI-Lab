
import bcrypt from "bcrypt";
import { db } from "../prisma/db.js";
import type {
  CreateUserInput,
  UpdateUserInput,
} from "../models/User.js";

export class UserAlreadyExistsError extends Error {}
export class UserNotFoundError extends Error {}

class UserService {
  async create(input: CreateUserInput) {
    const email = input.email.trim().toLowerCase();

    const existingUser = await db.orm.public.User
      .where({ email })
      .first();

    if (existingUser) {
      throw new UserAlreadyExistsError("E-mail já cadastrado.");
    }

    const hashedPassword = await bcrypt.hash(input.password, 12);

    const user = await db.orm.public.User.create({
      name: input.name.trim(),
      email,
      password: hashedPassword,
    });

    if (!user) {
      throw new Error("Não foi possível cadastrar o usuário.");
    }

    const { password, ...publicUser } = user;

    return publicUser;
  }

  async findAll() {
    const users = await db.orm.public.User.limit(100).all();

    return users.map(({ password, ...user }) => user);
  }

  async findById(id: string) {
    const user = await db.orm.public.User
      .where({ id })
      .first();

    if (!user) {
      throw new UserNotFoundError("Usuário não encontrado.");
    }

    const { password, ...publicUser } = user;

    return publicUser;
  }

  async update(id: string, input: UpdateUserInput) {
    const existingUser = await db.orm.public.User
      .where({ id })
      .first();

    if (!existingUser) {
      throw new UserNotFoundError("Usuário não encontrado.");
    }

    const changes: UpdateUserInput = {};

    if (input.name !== undefined) {
      changes.name = input.name.trim();
    }

    if (input.email !== undefined) {
      const email = input.email.trim().toLowerCase();

      const emailOwner = await db.orm.public.User
        .where({ email })
        .first();

      if (emailOwner && emailOwner.id !== id) {
        throw new UserAlreadyExistsError("E-mail já cadastrado.");
      }

      changes.email = email;
    }

    const updatedUser = await db.orm.public.User
      .where({ id })
      .update(changes);

    if (!updatedUser) {
      throw new UserNotFoundError("Usuário não encontrado.");
    }

    const { password, ...publicUser } = updatedUser;

    return publicUser;
  }

  async delete(id: string) {
    const existingUser = await db.orm.public.User
      .where({ id })
      .first();

    if (!existingUser) {
      throw new UserNotFoundError("Usuário não encontrado.");
    }

    await db.orm.public.User
      .where({ id })
      .delete();

    return {
      message: "Usuário excluído com sucesso.",
    };
  }
}

export default new UserService();
