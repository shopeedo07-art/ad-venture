import { credentialsConfigured, createSession, setSessionCookie, validCredentials } from "../server/auth.js";

export default function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Método não permitido." });
  }

  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  if (!credentialsConfigured()) {
    return res.status(503).json({ error: "A autenticação ainda não foi configurada no ambiente de hospedagem." });
  }

  const body = req.body || {};
  if (!validCredentials(body.username, body.password)) {
    return res.status(401).json({ error: "Usuário ou senha inválidos." });
  }

  setSessionCookie(res, createSession());
  return res.status(200).json({ ok: true });
}
