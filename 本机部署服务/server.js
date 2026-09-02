"use strict";

const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { URL } = require("url");

const HOST = "0.0.0.0";
const PORT = 8787;
const SERVICE_ROOT = __dirname;
const PACKAGE_ROOT = path.resolve(SERVICE_ROOT, "..");
const RELEASE_ROOT = path.join(SERVICE_ROOT, "release");
const APK_NAME = "PvZ2-Reflourished-1.4.2-private-server.apk";
const OBB_NAME = "main.675.com.ea.game.pvz2_rfl.obb";
const APK_FILE = path.join(RELEASE_ROOT, APK_NAME);
const OBB_FILE = path.join(PACKAGE_ROOT, "OBB", "com.ea.game.pvz2_rfl", OBB_NAME);
const CDN_ROOT = path.join(PACKAGE_ROOT, "CDN", "CDN.1.4.2");
const LOG_FILE = path.join(SERVICE_ROOT, "requests.log");
const PID_FILE = path.join(SERVICE_ROOT, "server.pid");

const knownHashes = {
  obb: "686d0869e94fb0ccbb0e1205ffac4a4840da0841a62b023e22a947f7860bb890",
  lawnStrings: "3e751e5d668700a83bd1d7cfdf6a73d7279998cffc9931c9b17ca2d4a49ee1f0",
};

function appendLog(message) {
  fs.appendFileSync(LOG_FILE, `${new Date().toISOString()} ${message}\n`, "utf8");
}

function sha256(filePath) {
  const hash = crypto.createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function sendJson(req, res) {
  const authority = req.headers.host || `192.168.31.139:${PORT}`;
  const manifest = {
    release: "1.4.2-zh-cn-boost-private",
    packageName: "com.ea.game.pvz2_rfl",
    apk: {
      url: `http://${authority}/apk/${APK_NAME}`,
      size: fs.statSync(APK_FILE).size,
      sha256: sha256(APK_FILE),
    },
    obb: {
      url: `http://${authority}/obb/${OBB_NAME}`,
      size: fs.statSync(OBB_FILE).size,
      sha256: knownHashes.obb,
    },
    cdn: {
      baseUrl: `http://${authority}/cdn`,
      version: "CDN.1.4.2",
      fileCount: 100,
      lawnStringsSha256: knownHashes.lawnStrings,
    },
  };
  const body = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`);
  res.writeHead(200, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-cache",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(body);
}

function safeCdnPath(rawPath, searchParams) {
  let relative = decodeURIComponent(rawPath).replaceAll("\\", "/");
  relative = relative.replace(/^\/cdn\/?/, "");

  for (const key of ["path", "file", "asset", "resource", "url"]) {
    if (!relative && searchParams.has(key)) {
      relative = decodeURIComponent(searchParams.get(key)).replaceAll("\\", "/");
    }
  }

  relative = relative.replace(/^https?:\/\/[^/]+\//, "");
  relative = relative.replace(/^cdn\//, "");
  relative = relative.replace(/^CDN\.1\.4\.2\//, "");
  relative = relative.replace(/^1\.4\.2\//, "");
  relative = relative.replace(/^\/+/, "");

  if (!relative || relative.split("/").includes("..")) {
    return null;
  }

  const resolved = path.resolve(CDN_ROOT, ...relative.split("/"));
  if (resolved !== CDN_ROOT && !resolved.startsWith(`${CDN_ROOT}${path.sep}`)) {
    return null;
  }
  return resolved;
}

function sendFile(req, res, filePath) {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found\n");
    return 404;
  }

  const size = fs.statSync(filePath).size;
  const range = req.headers.range;
  const headers = {
    "Accept-Ranges": "bytes",
    "Cache-Control": "public, max-age=3600",
    "Content-Type": "application/octet-stream",
    "Access-Control-Allow-Origin": "*",
  };

  if (range) {
    const match = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!match) {
      res.writeHead(416, { "Content-Range": `bytes */${size}` });
      res.end();
      return 416;
    }
    const start = match[1] ? Number(match[1]) : 0;
    const end = match[2] ? Math.min(Number(match[2]), size - 1) : size - 1;
    if (start > end || start >= size) {
      res.writeHead(416, { "Content-Range": `bytes */${size}` });
      res.end();
      return 416;
    }
    res.writeHead(206, {
      ...headers,
      "Content-Length": end - start + 1,
      "Content-Range": `bytes ${start}-${end}/${size}`,
    });
    if (req.method === "HEAD") {
      res.end();
    } else {
      fs.createReadStream(filePath, { start, end }).pipe(res);
    }
    return 206;
  }

  res.writeHead(200, { ...headers, "Content-Length": size });
  if (req.method === "HEAD") {
    res.end();
  } else {
    fs.createReadStream(filePath).pipe(res);
  }
  return 200;
}

const server = http.createServer((req, res) => {
  let status = 500;
  try {
    const parsed = new URL(req.url, `http://${req.headers.host || "localhost"}`);
    if (parsed.pathname === "/" || parsed.pathname === "/health") {
      const body = Buffer.from("PvZ2 Reflourished private deployment server: OK\n");
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Content-Length": body.length });
      res.end(body);
      status = 200;
    } else if (parsed.pathname === "/manifest.json") {
      sendJson(req, res);
      status = 200;
    } else if (parsed.pathname === `/apk/${APK_NAME}`) {
      status = sendFile(req, res, APK_FILE);
    } else if (parsed.pathname === `/obb/${OBB_NAME}`) {
      status = sendFile(req, res, OBB_FILE);
    } else if (parsed.pathname === "/cdn" || parsed.pathname === "/cdn/") {
      const body = Buffer.from("Hello World!\n");
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Content-Length": body.length });
      res.end(body);
      status = 200;
    } else if (parsed.pathname.startsWith("/cdn/")) {
      const filePath = safeCdnPath(parsed.pathname, parsed.searchParams);
      status = filePath ? sendFile(req, res, filePath) : 404;
      if (!filePath) {
        res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Invalid CDN path\n");
      }
    } else {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found\n");
      status = 404;
    }
    appendLog(`${req.socket.remoteAddress} ${req.method} ${req.url} ${status} range=${req.headers.range || "-"}`);
  } catch (error) {
    appendLog(`ERROR ${req.method} ${req.url} ${error.stack || error}`);
    if (!res.headersSent) {
      res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
    }
    res.end("Internal server error\n");
  }
});

server.listen(PORT, HOST, () => {
  fs.writeFileSync(PID_FILE, `${process.pid}\n`, "ascii");
  appendLog(`START pid=${process.pid} listen=${HOST}:${PORT}`);
  console.log(`PvZ2 private deployment server listening on http://${HOST}:${PORT}`);
});

function shutdown(signal) {
  appendLog(`STOP pid=${process.pid} signal=${signal}`);
  server.close(() => {
    try { fs.unlinkSync(PID_FILE); } catch (_) {}
    process.exit(0);
  });
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
