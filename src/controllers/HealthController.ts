
import type { Request, Response } from "express";

class HealthController {
  async check(_req: Request, res: Response) {
    return res.status(200).json({
      status: "online",
      message: "SecureAPI Lab está funcionando!",
      timestamp: new Date().toISOString(),
    });
  }
}

export default new HealthController();
