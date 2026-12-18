
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { db } from "../prisma/db.js";

class AuthService {
  async login(emailInput: string, password: string) {
    const email = emailInput.trim().toLowerCase();

    const user = await db.orm.public.User
      .where({ email })
      .first();

    if (!user) {
      throw new Error("INVALID_CREDENTIALS");
    }

    const passwordMatches = await bcrypt.compare(
      password,
      user.password
    );

    if (!passwordMatches) {
      throw new Error("INVALID_CREDENTIALS");
    }

    const secret = process.env.JWT_SECRET;

    if (!secret) {
      throw new Error("JWT_SECRET_NOT_CONFIGURED");
    }

    const token = jwt.sign(
      {
        sub: user.id,
        role: user.role,
      },
      secret,
      { expiresIn: "15m" }
    );

    const { password: _, ...publicUser } = user;

    return {
      user: publicUser,
      token,
      tokenType: "Bearer",
      expiresIn: "15m",
    };
  }
}

export default new AuthService();
