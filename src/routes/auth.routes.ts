
import { Router } from "express";
import AuthController from "../controllers/AuthController.js";
import { authenticateToken } from "../middlewares/auth.middleware.js";

const router = Router();

router.post("/login", AuthController.login);
router.get("/me", authenticateToken, AuthController.me);

export default router;
