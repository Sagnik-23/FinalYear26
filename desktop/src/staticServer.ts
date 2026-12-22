import fs from "fs";
import http from "http";
import path from "path";

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".ico": "image/x-icon",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

export interface PackagedStaticServer {
  url: string;
  origin: string;
  close: () => Promise<void>;
}

/**
 * Lightweight, zero-dependency loopback-only static file server used when
 * Electron runs as a packaged Windows application (serving `frontend/out/`).
 *
 * - Binds strictly to 127.0.0.1 on an OS-assigned ephemeral port (0).
 * - Blocks path traversal outside `staticRoot`.
 * - Maps Next.js `trailingSlash: true` routes cleanly so refreshes work.
 */
export async function startPackagedStaticServer(staticRoot: string): Promise<PackagedStaticServer> {
  const resolvedRoot = path.resolve(staticRoot);
  const rootWithSep = resolvedRoot.endsWith(path.sep) ? resolvedRoot : resolvedRoot + path.sep;

  const resolveCandidateFile = (requestPath: string): string | null => {
    const cleanPath = decodeURIComponent(requestPath.split("?")[0] || "/");
    if (cleanPath.includes("\0")) return null;

    const relative = cleanPath.replace(/^\/+/, "");
    const direct = path.resolve(resolvedRoot, relative);
    if (direct !== resolvedRoot && !direct.startsWith(rootWithSep)) {
      return null;
    }

    if (fs.existsSync(direct) && fs.statSync(direct).isFile()) {
      return direct;
    }

    const nestedIndex = path.resolve(direct, "index.html");
    if (nestedIndex.startsWith(rootWithSep) && fs.existsSync(nestedIndex)) {
      return nestedIndex;
    }

    const asHtml = `${direct}.html`;
    if (asHtml.startsWith(rootWithSep) && fs.existsSync(asHtml)) {
      return asHtml;
    }

    return null;
  };

  const server = http.createServer((req, res) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405);
      res.end("Method Not Allowed");
      return;
    }

    try {
      const targetFile =
        resolveCandidateFile(req.url || "/") ||
        path.join(resolvedRoot, "404", "index.html");

      if (!fs.existsSync(targetFile)) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }

      const ext = path.extname(targetFile).toLowerCase();
      const is404 = targetFile.endsWith(path.join("404", "index.html"));
      res.writeHead(is404 ? 404 : 200, {
        "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
        "X-Content-Type-Options": "nosniff",
      });

      if (req.method === "HEAD") {
        res.end();
        return;
      }

      fs.createReadStream(targetFile).pipe(res);
    } catch {
      res.writeHead(500);
      res.end("Internal Server Error");
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    server.close();
    throw new Error("Failed to bind packaged static server on loopback.");
  }

  const origin = `http://127.0.0.1:${addr.port}`;
  return {
    url: `${origin}/`,
    origin,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}
