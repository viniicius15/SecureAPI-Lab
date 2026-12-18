
import { Router } from "express";
import UserController from "../controllers/UserController.js";

import { authenticateToken } from "../middlewares/auth.middleware.js";
import {
  authorizeRoles,
  authorizeSelfOrAdmin,
} from "../middlewares/role.middleware.js";

const router = Router();

// Cadastro público: não exige token.
router.post("/", UserController.create);

// Todas as rotas abaixo exigem autenticação.
router.use(authenticateToken);

// Apenas ADMIN pode listar todos os usuários.
router.get(
  "/",
  authorizeRoles("ADMIN"),
  UserController.index
);

// USER acessa apenas o próprio perfil.
// ADMIN acessa qualquer perfil.
router.get(
  "/:id",
  authorizeSelfOrAdmin,
  UserController.show
);

router.patch(
  "/:id",
  authorizeSelfOrAdmin,
  UserController.update
);

router.delete(
  "/:id",
  authorizeSelfOrAdmin,
  UserController.delete
);

export default router;
