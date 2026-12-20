import { Router } from "express";
import { API_VERSION } from "../config/constants.js";

export function createHealthRouter(): Router {
  const router = Router();

  router.get("/", (req, res) => {
    res.json({
      apiVersion: API_VERSION,
      status: "ok",
      service: "qrtrust-analysis-backend",
      timestamp: new Date().toISOString(),
      requestId: req.requestId
    });
  });

  return router;
}
