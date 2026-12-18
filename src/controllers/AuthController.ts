
import type { Request, Response } from "express";
import { z } from "zod";
import AuthService from "../services/AuthService.js";
import UserService from "../services/UserService.js";
import { AuthenticatedRequest } from "../middlewares/auth.middleware.js";

const loginSchema = z.object({
    email: z.string().trim().email().max(254),
    password: z.string().min(1).max(64),
}).strict();

class AuthController {
    async login(req: Request, res: Response) {
        const validation = loginSchema.safeParse(req.body);

        if (!validation.success) {
            return res.status(400).json({
                message: "Dados inválidos.",
                errors: validation.error.flatten(),
            });
        }

        try {
            const result = await AuthService.login(
                validation.data.email,
                validation.data.password
            );

            return res.status(200).json({
                message: "Login realizado com sucesso.",
                ...result,
            });
        } catch (error) {
            if (
                error instanceof Error &&
                error.message === "INVALID_CREDENTIALS"
            ) {
                return res.status(401).json({
                    message: "E-mail ou senha incorretos.",
                });
            }

            console.error(error);

            return res.status(500).json({
                message: "Erro interno do servidor.",
            });
        }
    }

    async me(req: AuthenticatedRequest, res: Response) {
        if (!req.user) {
            return res.status(401).json({
                message: "Não autenticado.",
            });
        }

        try {
            const user = await UserService.findById(req.user.id);

            return res.status(200).json({ user });
        } catch (error) {
            console.error(error);

            return res.status(404).json({
                message: "Usuário não encontrado.",
            });
        }
    }
}

export default new AuthController();
