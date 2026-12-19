import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import express from "express";

const login = `<!doctype html><html lang="id"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Masuk · Excalidraw Boards</title>
<style>
body{display:grid;place-items:center;min-height:100svh;margin:0;background:#f5f4ff;color:#252336;font:16px system-ui}
form{width:min(320px,75vw);padding:32px;background:white;border-radius:18px;box-shadow:0 8px 36px #28176d12}
h1{font-size:23px;margin:0 0 24px}input,button{display:block;box-sizing:border-box;width:100%;font:inherit;border-radius:9px;padding:12px}
input{margin:8px 0 16px;border:1px solid #bbb6d4}button{background:#5546be;color:white;border:0;cursor:pointer}
p{color:#a22}
</style><form method="post" action="/login"><h1>Excalidraw Boards</h1>
<label>Password<input name="password" type="password" autocomplete="current-password" autofocus required></label>
<!--error--><button>Masuk</button></form></html>`;

function matches(input: unknown, secret: string) {
  const hash = (s: string) => createHash("sha256").update(s).digest();
  return typeof input === "string" && timingSafeEqual(hash(input), hash(secret));
}

export function access(publicUrl: string, password = process.env.BOARD_PASSWORD, token = process.env.MCP_TOKEN) {
  const router = express.Router();
  const { origin, protocol } = new URL(publicUrl);
  const secure = protocol === "https:";
  const cookie = secure ? "__Host-board" : "board";
  const lifetime = 12 * 3600_000;
  const sessions = new Map<string, number>();
  // Single-user deployment behind a proxy. Never trust client-supplied forwarding headers.
  let failures: number[] = [];
  router.get("/healthz", (_req, res) => { res.send("ok"); });
  router.use((req, res, next) => {
    res.set("Cache-Control", "private, no-store");
    if (!password?.trim()) return res.status(503).send("BOARD_PASSWORD is required");
    if (req.get("Origin") && req.get("Origin") !== origin) return res.sendStatus(403);
    next();
  });
  router.all("/mcp", (req, res, next) => {
    if (!token?.trim() || token === password) return res.sendStatus(403);
    if (!matches(req.get("Authorization"), "Bearer " + token)) {
      return res.set("WWW-Authenticate", "Bearer").sendStatus(401);
    }
    next("router");
  });
  router.use((_req, res, next) => {
    res.set("X-Frame-Options", "DENY");
    next();
  });
  const page = (res: express.Response, status = 200, message = "") => {
    res.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
    res.status(status).send(login.replace("<!--error-->", message ? `<p role="alert">${message}</p>` : ""));
  };
  router.post("/login", express.urlencoded({ extended: false, limit: "4kb" }), (req, res) => {
    if (req.get("Origin") !== origin) return res.sendStatus(403);
    const now = Date.now();
    failures = failures.filter(t => now - t < 60_000);
    if (failures.length >= 10) return page(res, 429, "Coba lagi dalam satu menit.");
    if (!password || !matches(req.body?.password, password)) {
      failures.push(now);
      return page(res, 401, "Password salah.");
    }
    failures = [];
    for (const [id, expiry] of sessions) if (expiry <= now) sessions.delete(id);
    if (sessions.size >= 32) sessions.delete(sessions.keys().next().value!);
    const id = randomBytes(32).toString("hex");
    sessions.set(id, now + lifetime);
    res.cookie(cookie, id, { secure, httpOnly: true, sameSite: "lax", path: "/", maxAge: lifetime });
    res.redirect(303, "/");
  });
  router.use((req, res, next) => {
    const id = req.headers.cookie?.split(/;\s*/).find(s => s.startsWith(cookie + "="))?.slice(cookie.length + 1) ?? "";
    const expiry = sessions.get(id) ?? 0;
    if (expiry <= Date.now()) {
      if (req.method === "GET" && !/^\/api(\/|$)/i.test(req.path) && req.accepts("html")) return page(res);
      return res.sendStatus(401);
    }
    if (!["GET", "HEAD"].includes(req.method) && req.get("Origin") !== origin) return res.sendStatus(403);
    if (req.method === "POST" && req.path === "/logout") {
      sessions.delete(id);
      res.clearCookie(cookie, { secure, path: "/" });
      return res.redirect(303, "/");
    }
    res.locals.sessionExpiry = expiry;
    next();
  });
  return router;
}
