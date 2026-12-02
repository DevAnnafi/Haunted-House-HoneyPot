// Serves the static export (out/) for the Playwright tests, the way the API's StaticFiles
// mount does: /login/ -> out/login/index.html. Not used in production. No dependencies.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("../out", import.meta.url)));
const port = Number(process.env.PORT ?? 4173);

// The tests run under the same Content-Security-Policy production sends. It is read from the
// Caddyfile (the only place it is defined), so the two cannot drift apart. If the Caddyfile
// has no such line the server refuses to start, instead of silently testing without a policy.
const caddyfile = readFileSync(fileURLToPath(new URL("../../Caddyfile", import.meta.url)), "utf8");
const cspMatch = caddyfile.match(/^\s*Content-Security-Policy\s+"([^"]+)"/m);
if (!cspMatch) throw new Error("Content-Security-Policy line not found in the Caddyfile");
const CSP = cspMatch[1];

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

async function fileFor(pathname) {
  const decoded = decodeURIComponent(pathname);
  const target = resolve(join(root, normalize(decoded)));
  if (target !== root && !target.startsWith(root + sep)) return null; // no escaping out/
  try {
    const info = await stat(target);
    if (info.isDirectory()) return { redirect: decoded.endsWith("/") ? null : decoded + "/", path: join(target, "index.html") };
    return { path: target };
  } catch {
    return null;
  }
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  const found = await fileFor(url.pathname);
  if (found?.redirect) {
    res.writeHead(308, { Location: found.redirect + url.search }).end();
    return;
  }
  try {
    if (!found) throw new Error("not found");
    const body = await readFile(found.path);
    res.writeHead(200, {
      "Content-Type": TYPES[extname(found.path)] ?? "application/octet-stream",
      "Cache-Control": "no-store",
      "Content-Security-Policy": CSP,
    });
    res.end(body);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" }).end("not found");
  }
}).listen(port, "127.0.0.1", () => console.log(`serving ${root} on http://127.0.0.1:${port}`));
