
import type { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import type { UserRole } from "../models/User.js";
import UserService from "../services/UserService.js";

export interface AuthenticatedRequest extends Request {
  user?: {
    id: string;
    role: UserRole;
  };
}

export async function authenticateToken(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
) {
  const authorization = req.headers.authorization;

  if (!authorization?.startsWith("Bearer ")) {
    return res.status(401).json({
      message: "Token de autenticação não fornecido.",
    });
  }

  const token = authorization.slice(7);
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    return res.status(500).json({
      message: "Configuração de autenticação indisponível.",
    });
  }

  let userId: string;

  try {
    const decoded = jwt.verify(token, secret);

    if (
      typeof decoded === "string" ||
      typeof decoded.sub !== "string" ||
      (decoded.role !== "USER" && decoded.role !== "ADMIN")
    ) {
      return res.status(401).json({
        message: "Token inválido.",
      });
    }

    userId = decoded.sub;
  } catch {
    return res.status(401).json({
      message: "Token inválido ou expirado.",
    });
  }

  // A01 (Broken Access Control): o token prova a identidade (sub) e a
  // integridade, mas NÃO é fonte de verdade para autorização. Revalidamos o
  // estado atual do usuário no banco a cada requisição, de modo que tokens de
  // contas excluídas ou com papel alterado percam efeito imediatamente.
  try {
    const user = await UserService.findById(userId);

    req.user = {
      id: user.id,
      role: user.role,
    };

    return next();
  } catch {
    return res.status(401).json({
      message: "Sessão inválida: usuário inexistente.",
    });
  }
}
