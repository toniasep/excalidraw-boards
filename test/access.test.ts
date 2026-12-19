import express from "express";
import type { AddressInfo } from "node:net";
import { once } from "node:events";
import { expect, test } from "vitest";
import { access } from "../server/access.ts";

test("browser sessions and MCP credentials are isolated", async () => {
  const origin = "https://example.test";
  const app = express();
  app.use("/locked", access(origin, "", ""));
  app.use(access(origin, "test-password", "test-agent"));
  app.use((_req, res) => { res.send("protected"); });
  const server = app.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const url = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
    const post = (password: string) => fetch(url + "/login", {
      method: "POST", headers: { origin }, body: new URLSearchParams({password}), redirect: "manual"
    });
    expect((await fetch(url + "/locked/")).status).toBe(503);
    expect(await (await fetch(url)).text()).toContain('type="password"');
    for (const path of ["/api/tree", "/api/events", "/mcp"]) {
      expect((await fetch(url + path)).status).toBe(401);
    }
    const agent = { authorization: "Bearer test-agent" };
    expect((await fetch(url + "/api/tree", {headers: agent})).status).toBe(401);
    expect(await (await fetch(url + "/mcp", {method:"POST", headers:agent})).text()).toBe("protected");
    expect((await post("wrong")).status).toBe(401);
    const result = await post("test-password");
    expect(result.status).toBe(303);
    const header = result.headers.get("set-cookie")!;
    expect(header).toContain("HttpOnly");
    expect(header).toContain("Secure");
    const cookie = header.split(";")[0];
    expect((await fetch(url + "/mcp", {headers:{cookie}})).status).toBe(401);
    expect(await (await fetch(url + "/api/tree", {headers:{cookie}})).text()).toBe("protected");
    expect((await fetch(url + "/api/boards", {method:"POST",headers:{cookie,origin:"https://other.test"}})).status).toBe(403);
    await fetch(url + "/logout", {method:"POST",headers:{cookie,origin},redirect:"manual"});
    expect((await fetch(url + "/api/tree", {headers:{cookie}})).status).toBe(401);
    for (let i=0;i<10;i++) expect((await post("wrong")).status).toBe(401);
    expect((await post("wrong")).status).toBe(429);
  } finally {
    server.close();
  }
});
