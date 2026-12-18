
import type { Request, Response } from "express";
import { z } from "zod";

import UserService, {
  UserAlreadyExistsError,
  UserNotFoundError,
} from "../services/UserService.js";

const createUserSchema = z.object({
  name: z.string().trim().min(2).max(100),
  email: z.string().trim().email().max(254),
  password: z.string().min(12).max(64),
}).strict();

const updateUserSchema = z.object({
  name: z.string().trim().min(2).max(100).optional(),
  email: z.string().trim().email().max(254).optional(),
}).strict().refine(
  (data) => data.name !== undefined || data.email !== undefined,
  { message: "Informe ao menos um campo para atualizar." }
);

function getUserId(req: Request, res: Response): string | null {
  const id = req.params.id;

  if (typeof id !== "string" || id.trim() === "") {
    res.status(400).json({ message: "ID inválido." });
    return null;
  }

  return id;
}

function handleError(res: Response, error: unknown) {
  if (error instanceof UserAlreadyExistsError) {
    return res.status(409).json({ message: error.message });
  }

  if (error instanceof UserNotFoundError) {
    return res.status(404).json({ message: error.message });
  }

  console.error(error);

  return res.status(500).json({
    message: "Erro interno do servidor.",
  });
}

class UserController {
  async create(req: Request, res: Response) {
    const validation = createUserSchema.safeParse(req.body);

    if (!validation.success) {
      return res.status(400).json({
        message: "Dados inválidos.",
        errors: validation.error.flatten(),
      });
    }

    if (
      Buffer.byteLength(validation.data.password, "utf8") > 72
    ) {
      return res.status(400).json({
        message: "A senha ultrapassa o limite permitido.",
      });
    }

    try {
      const user = await UserService.create(validation.data);

      return res.status(201).json({
        message: "Usuário cadastrado com sucesso.",
        user,
      });
    } catch (error) {
      return handleError(res, error);
    }
  }

  async index(_req: Request, res: Response) {
    try {
      const users = await UserService.findAll();

      return res.status(200).json({ users });
    } catch (error) {
      return handleError(res, error);
    }
  }

  async show(req: Request, res: Response) {
    const id = getUserId(req, res);
    if (!id) return;

    try {
      const user = await UserService.findById(id);

      return res.status(200).json({ user });
    } catch (error) {
      return handleError(res, error);
    }
  }

  async update(req: Request, res: Response) {
    const id = getUserId(req, res);
    if (!id) return;

    const validation = updateUserSchema.safeParse(req.body);

    if (!validation.success) {
      return res.status(400).json({
        message: "Dados inválidos.",
        errors: validation.error.flatten(),
      });
    }

    try {
      const user = await UserService.update(id, validation.data);

      return res.status(200).json({
        message: "Usuário atualizado com sucesso.",
        user,
      });
    } catch (error) {
      return handleError(res, error);
    }
  }

  async delete(req: Request, res: Response) {
    const id = getUserId(req, res);
    if (!id) return;

    try {
      const result = await UserService.delete(id);

      return res.status(200).json(result);
    } catch (error) {
      return handleError(res, error);
    }
  }
}

export default new UserController();
