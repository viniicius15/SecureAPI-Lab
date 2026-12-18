
import type { Response, NextFunction } from "express";
import type {
  AuthenticatedRequest,
} from "./auth.middleware.js";
import type { UserRole } from "../models/User.js";

export function authorizeRoles(...allowedRoles: UserRole[]) {
  return (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ) => {
    if (!req.user) {
      return res.status(401).json({
        message: "Não autenticado.",
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        message: "Você não tem permissão para realizar esta ação.",
      });
    }

    return next();
  };
}

export function authorizeSelfOrAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
) {
  if (!req.user) {
    return res.status(401).json({
      message: "Não autenticado.",
    });
  }

  const targetId = req.params.id;

  if (
    req.user.role !== "ADMIN" &&
    (typeof targetId !== "string" || targetId !== req.user.id)
  ) {
    return res.status(403).json({
      message: "Você só pode acessar sua própria conta.",
    });
  }

  return next();
}
