import http from "node:http";
import worker from "./src/index.js";

const PORT = Number(process.env.PORT || 8787);
const MAX_BODY_BYTES = 32 * 1024;

function buildEnv() {
  return {
    GEMINI_API_KEY: process.env.GEMINI_API_KEY || "",
    GEMINI_MODEL: process.env.GEMINI_MODEL || "",
    GROQ_API_KEY: process.env.GROQ_API_KEY || "",
    GROQ_MODEL: process.env.GROQ_MODEL || "",
    ADMIN_WEBHOOK_URL: process.env.ADMIN_WEBHOOK_URL || "",
  };
}

const server = http.createServer(async (req, res) => {
  try {
    const method = req.method || "GET";
    const host = req.headers.host || `127.0.0.1:${PORT}`;
    const url = `http://${host}${req.url || "/"}`;

    let body;
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      const chunks = [];
      let total = 0;
      for await (const chunk of req) {
        total += chunk.length;
        if (total > MAX_BODY_BYTES) {
          res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ error: "Payload terlalu besar." }));
          return;
        }
        chunks.push(chunk);
      }
      body = Buffer.concat(chunks);
    }

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === "string") {
        headers.set(k, v);
      } else if (Array.isArray(v)) {
        headers.set(k, v.join(", "));
      }
    }
    const fwd = req.headers["x-forwarded-for"];
    const clientIp =
      typeof fwd === "string" && fwd.trim()
        ? fwd.split(",")[0].trim()
        : req.socket.remoteAddress || "local";
    if (!headers.has("cf-connecting-ip")) {
      headers.set("cf-connecting-ip", clientIp);
    }

    const webReq = new Request(url, { method, headers, body });
    const webRes = await worker.fetch(webReq, buildEnv());

    const outHeaders = {};
    webRes.headers.forEach((v, k) => {
      outHeaders[k] = v;
    });
    res.writeHead(webRes.status, outHeaders);
    const outBuf = Buffer.from(await webRes.arrayBuffer());
    res.end(outBuf);
  } catch {
    res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ error: "Internal Server Error" }));
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`dping-proxy listening on :${PORT}`);
});
