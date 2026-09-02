"use strict";

const fs = require("fs");
const http = require("http");
const path = require("path");
const { URL } = require("url");

const HOST = "0.0.0.0";
const PORT = Number(process.env.PVZ2_PORT || 23323);
const ROOT = process.env.PVZ2_ROOT || "/home/bgcol/pvz2-private-server";
const APK_NAME = "PvZ2-Reflourished-1.4.2-public-server.apk";
const OBB_NAME = "main.675.com.ea.game.pvz2_rfl.obb";
const APK_FILE = path.join(ROOT, "release", APK_NAME);
const OBB_FILE = path.join(ROOT, "obb", OBB_NAME);
const CDN_ROOT = path.join(ROOT, "cdn", "CDN.1.4.2");
const REQUEST_LOG = path.join(ROOT, "requests.log");

const hashes = {
  apk: "df7328c5e239ff05c387569f4db1b4da80aa439ed058f9ee08998d5a01cfd432",
  obb: "f13498fab2aaeb143efe9efb0bc15311c70c0444d4e3537a266fd3a6b3bef880",
  lawnStrings: "3e751e5d668700a83bd1d7cfdf6a73d7279998cffc9931c9b17ca2d4a49ee1f0",
};

function log(line) {
  fs.appendFile(REQUEST_LOG, `${new Date().toISOString()} ${line}\n`, () => {});
}

function reply(res, status, contentType, body, extra = {}) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(body);
  res.writeHead(status, {
    "Content-Type": contentType,
    "Content-Length": data.length,
    "Access-Control-Allow-Origin": "*",
    ...extra,
  });
  res.end(data);
}

function sendFile(req, res, filePath) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (_) {
    reply(res, 404, "text/plain; charset=utf-8", "Not found\n");
    return 404;
  }
  if (!stat.isFile()) {
    reply(res, 404, "text/plain; charset=utf-8", "Not found\n");
    return 404;
  }

  const headers = {
    "Accept-Ranges": "bytes",
    "Cache-Control": "public, max-age=3600",
    "Content-Type": "application/octet-stream",
    "Access-Control-Allow-Origin": "*",
  };
  const range = req.headers.range;
  if (!range) {
    res.writeHead(200, { ...headers, "Content-Length": stat.size });
    if (req.method === "HEAD") res.end();
    else fs.createReadStream(filePath).pipe(res);
    return 200;
  }

  const match = /^bytes=(\d*)-(\d*)$/.exec(range);
  if (!match) {
    res.writeHead(416, { "Content-Range": `bytes */${stat.size}` });
    res.end();
    return 416;
  }
  const start = match[1] ? Number(match[1]) : 0;
  const end = match[2] ? Math.min(Number(match[2]), stat.size - 1) : stat.size - 1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || start >= stat.size) {
    res.writeHead(416, { "Content-Range": `bytes */${stat.size}` });
    res.end();
    return 416;
  }
  res.writeHead(206, {
    ...headers,
    "Content-Length": end - start + 1,
    "Content-Range": `bytes ${start}-${end}/${stat.size}`,
  });
  if (req.method === "HEAD") res.end();
  else fs.createReadStream(filePath, { start, end }).pipe(res);
  return 206;
}

function cdnPath(pathname, searchParams) {
  let relative = decodeURIComponent(pathname).replace(/\\/g, "/").replace(/^\/cdn\/?/, "");
  for (const key of ["path", "file", "asset", "resource", "url"]) {
    if (!relative && searchParams.has(key)) relative = decodeURIComponent(searchParams.get(key)).replace(/\\/g, "/");
  }
  relative = relative.replace(/^https?:\/\/[^/]+\//, "");
  relative = relative.replace(/^cdn\//, "");
  relative = relative.replace(/^CDN\.1\.4\.2\//, "");
  relative = relative.replace(/^1\.4\.2\//, "");
  relative = relative.replace(/^\/+/, "");
  if (!relative || relative.split("/").includes("..")) return null;
  const resolved = path.resolve(CDN_ROOT, ...relative.split("/"));
  return resolved.startsWith(`${CDN_ROOT}${path.sep}`) ? resolved : null;
}

function manifest(req) {
  const authority = req.headers.host || `www.bgcol.cn:${PORT}`;
  return {
    release: "1.4.2-zh-cn-boost-settings-v3",
    packageName: "com.ea.game.pvz2_rfl",
    apk: {
      url: `http://${authority}/apk/${APK_NAME}`,
      size: fs.statSync(APK_FILE).size,
      sha256: hashes.apk,
    },
    obb: {
      url: `http://${authority}/obb/${OBB_NAME}`,
      size: fs.statSync(OBB_FILE).size,
      sha256: hashes.obb,
    },
    cdn: {
      baseUrl: `http://${authority}/cdn`,
      version: "CDN.1.4.2",
      fileCount: 100,
      lawnStringsSha256: hashes.lawnStrings,
    },
  };
}

const server = http.createServer((req, res) => {
  let status = 500;
  const parsed = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  try {
    if (parsed.pathname === "/" || parsed.pathname === "/health") {
      const statusBody = {
        ok: true,
        service: "PvZ2 Reflourished private deployment",
        release: "1.4.2-zh-cn-boost-settings-v3",
      };
      reply(res, 200, "application/json; charset=utf-8", `${JSON.stringify(statusBody, null, 2)}\n`, { "Cache-Control": "no-cache" });
      status = 200;
    } else if (parsed.pathname === "/manifest.json") {
      reply(res, 200, "application/json; charset=utf-8", `${JSON.stringify(manifest(req), null, 2)}\n`, { "Cache-Control": "no-cache" });
      status = 200;
    } else if (parsed.pathname === `/apk/${APK_NAME}`) {
      status = sendFile(req, res, APK_FILE);
    } else if (parsed.pathname === `/obb/${OBB_NAME}`) {
      status = sendFile(req, res, OBB_FILE);
    } else if (parsed.pathname === "/cdn" || parsed.pathname === "/cdn/") {
      reply(res, 200, "text/plain; charset=utf-8", "Hello World!\n", { "Cache-Control": "no-cache" });
      status = 200;
    } else if (parsed.pathname.startsWith("/cdn/")) {
      const target = cdnPath(parsed.pathname, parsed.searchParams);
      status = target ? sendFile(req, res, target) : 404;
      if (!target) reply(res, 404, "text/plain; charset=utf-8", "Invalid CDN path\n");
    } else {
      reply(res, 404, "application/json; charset=utf-8", '{"ok":false,"error":"not found"}\n');
      status = 404;
    }
  } catch (error) {
    if (!res.headersSent) reply(res, 500, "text/plain; charset=utf-8", "Internal server error\n");
    else res.destroy();
    log(`ERROR ${req.method} ${req.url} ${error.stack || error}`);
  } finally {
    log(`${req.socket.remoteAddress} ${req.method} ${req.url} ${status} range=${req.headers.range || "-"}`);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`${new Date().toISOString()} PvZ2 private server listening on ${HOST}:${PORT}`);
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => server.close(() => process.exit(0)));
}
