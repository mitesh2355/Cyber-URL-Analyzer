import http from "node:http";
import https from "node:https";
import dns from "node:dns/promises";
import tls from "node:tls";
import { URL } from "node:url";
import path from "node:path";
import fs from "node:fs/promises";
import { createReadStream } from "node:fs";

const PORT = Number(process.env.PORT || 4173);
const PUBLIC_DIR = path.join(process.cwd(), "public");
const MAX_BODY = 900_000;
const MAX_LINKS = 80;
const SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy"
];

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml; charset=utf-8"
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  res.end(JSON.stringify(data));
}

function normalizeUrl(input) {
  const raw = String(input || "").trim();
  const withProtocol = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const parsed = new URL(withProtocol);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only http and https URLs are supported.");
  }
  parsed.hash = "";
  return parsed;
}

function requestUrl(target, method = "GET", timeoutMs = 12000) {
  return new Promise((resolve, reject) => {
    const startedAt = performance.now();
    const client = target.protocol === "https:" ? https : http;
    const req = client.request(
      target,
      {
        method,
        timeout: timeoutMs,
        headers: {
          "user-agent": "CyberURLAnalyzer/1.0 (+local security check)",
          accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.7"
        }
      },
      (response) => {
        const chunks = [];
        let bytes = 0;

        response.on("data", (chunk) => {
          bytes += chunk.length;
          if (bytes <= MAX_BODY) chunks.push(chunk);
          if (bytes > MAX_BODY) response.destroy();
        });

        response.on("end", () => {
          resolve({
            statusCode: response.statusCode || 0,
            statusMessage: response.statusMessage || "",
            headers: response.headers,
            finalUrl: target.href,
            body: Buffer.concat(chunks).toString("utf8"),
            bytes,
            durationMs: Math.round(performance.now() - startedAt)
          });
        });
      }
    );

    req.on("timeout", () => req.destroy(new Error("Request timed out.")));
    req.on("error", reject);
    req.end();
  });
}

async function followRedirects(startUrl) {
  const redirects = [];
  let current = startUrl;

  for (let i = 0; i < 6; i += 1) {
    const response = await requestUrl(current);
    const location = response.headers.location;
    const isRedirect = response.statusCode >= 300 && response.statusCode < 400 && location;
    redirects.push({
      url: current.href,
      status: response.statusCode,
      durationMs: response.durationMs
    });

    if (!isRedirect) return { response, redirects, finalUrl: current };
    current = new URL(location, current);
  }

  const response = await requestUrl(current);
  redirects.push({ url: current.href, status: response.statusCode, durationMs: response.durationMs });
  return { response, redirects, finalUrl: current };
}

async function getCertificateInfo(hostname, port = 443) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port, servername: hostname, timeout: 8000 },
      () => {
        const cert = socket.getPeerCertificate();
        socket.end();
        if (!cert || !cert.valid_to) {
          resolve(null);
          return;
        }
        const validTo = new Date(cert.valid_to);
        resolve({
          issuer: cert.issuer?.O || cert.issuer?.CN || "Unknown",
          subject: cert.subject?.CN || hostname,
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining: Math.ceil((validTo.getTime() - Date.now()) / 86_400_000),
          fingerprint: cert.fingerprint256 || cert.fingerprint || ""
        });
      }
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}

async function lookupDns(hostname) {
  const results = {};
  const recordTypes = ["A", "AAAA", "MX", "TXT", "NS"];
  await Promise.all(
    recordTypes.map(async (type) => {
      try {
        results[type] = await dns.resolve(hostname, type);
      } catch {
        results[type] = [];
      }
    })
  );
  return results;
}

function extractLinks(html, baseUrl) {
  const links = new Map();
  const regex = /<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let match;

  while ((match = regex.exec(html)) && links.size < MAX_LINKS) {
    const raw = match[1].trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("mailto:") || raw.startsWith("tel:") || raw.startsWith("javascript:")) {
      continue;
    }
    try {
      const url = new URL(raw, baseUrl);
      if (["http:", "https:"].includes(url.protocol)) {
        url.hash = "";
        links.set(url.href, {
          url: url.href,
          internal: url.hostname === baseUrl.hostname
        });
      }
    } catch {
      // Ignore malformed href values.
    }
  }

  return [...links.values()];
}

async function checkLinks(links) {
  const results = [];
  const queue = [...links.slice(0, MAX_LINKS)];
  const workers = Array.from({ length: 8 }, async () => {
    while (queue.length) {
      const link = queue.shift();
      try {
        const target = new URL(link.url);
        const response = await requestUrl(target, "HEAD", 8000).catch(() => requestUrl(target, "GET", 8000));
        results.push({
          ...link,
          status: response.statusCode,
          ok: response.statusCode >= 200 && response.statusCode < 400,
          durationMs: response.durationMs
        });
      } catch (error) {
        results.push({
          ...link,
          status: 0,
          ok: false,
          durationMs: null,
          error: error.message
        });
      }
    }
  });
  await Promise.all(workers);
  return results.sort((a, b) => Number(a.ok) - Number(b.ok) || a.url.localeCompare(b.url));
}

function scoreSecurity({ url, response, certificate, dnsRecords, linkResults }) {
  const findings = [];
  let score = 100;

  if (url.protocol !== "https:") {
    score -= 25;
    findings.push({ level: "high", title: "HTTPS missing", detail: "Site is using HTTP, so traffic can be intercepted or modified." });
  }

  if (certificate && certificate.daysRemaining < 15) {
    score -= 14;
    findings.push({ level: "medium", title: "TLS certificate expires soon", detail: `Certificate has ${certificate.daysRemaining} day(s) remaining.` });
  }

  for (const header of SECURITY_HEADERS) {
    if (!response.headers[header]) {
      score -= header === "strict-transport-security" || header === "content-security-policy" ? 9 : 5;
      findings.push({ level: header === "strict-transport-security" || header === "content-security-policy" ? "medium" : "low", title: `${header} missing`, detail: "Security header was not present in the final response." });
    }
  }

  const broken = linkResults.filter((link) => !link.ok).length;
  if (broken > 0) {
    score -= Math.min(18, broken * 3);
    findings.push({ level: "medium", title: "Broken or blocked links found", detail: `${broken} of ${linkResults.length} checked link(s) did not return a healthy status.` });
  }

  const txtFlat = JSON.stringify(dnsRecords.TXT || []).toLowerCase();
  if (!txtFlat.includes("v=spf1")) {
    score -= 4;
    findings.push({ level: "low", title: "SPF record not detected", detail: "Domain TXT records did not show an SPF policy." });
  }

  return {
    score: Math.max(0, Math.min(100, Math.round(score))),
    findings
  };
}

function getTechSignals(response, html) {
  const headers = response.headers;
  const poweredBy = headers["x-powered-by"];
  const server = headers.server;
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i)?.[1];
  const frameworks = [];

  if (/wp-content|wordpress/i.test(html)) frameworks.push("WordPress");
  if (/react|__next|next\/static/i.test(html)) frameworks.push("React/Next.js");
  if (/vue|nuxt/i.test(html)) frameworks.push("Vue/Nuxt");
  if (/shopify/i.test(html)) frameworks.push("Shopify");

  return { server, poweredBy, generator, frameworks: [...new Set(frameworks)] };
}

async function analyze(input) {
  const startUrl = normalizeUrl(input);
  let pageResult;
  try {
    pageResult = await followRedirects(startUrl);
  } catch (error) {
    throw new Error(`Target request failed: ${error.message}`);
  }

  const { response, redirects, finalUrl } = pageResult;
  const [dnsRecords, certificate] = await Promise.all([
    lookupDns(startUrl.hostname),
    startUrl.protocol === "https:" ? getCertificateInfo(startUrl.hostname) : Promise.resolve(null)
  ]);

  const html = response.body || "";
  const links = extractLinks(html, finalUrl);
  const linkResults = await checkLinks(links);
  const security = scoreSecurity({ url: finalUrl, response, certificate, dnsRecords, linkResults });

  return {
    input: input,
    finalUrl: finalUrl.href,
    hostname: finalUrl.hostname,
    status: response.statusCode,
    statusMessage: response.statusMessage,
    responseTimeMs: response.durationMs,
    bytesRead: response.bytes,
    redirects,
    headers: response.headers,
    security,
    certificate,
    dnsRecords,
    links: {
      totalFound: links.length,
      checked: linkResults.length,
      healthy: linkResults.filter((link) => link.ok).length,
      broken: linkResults.filter((link) => !link.ok).length,
      results: linkResults
    },
    tech: getTechSignals(response, html)
  };
}

async function serveStatic(req, res) {
  const reqUrl = new URL(req.url, `http://${req.headers.host}`);
  const safePath = reqUrl.pathname === "/" ? "/index.html" : decodeURIComponent(reqUrl.pathname);
  const filePath = path.normalize(path.join(PUBLIC_DIR, safePath));

  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }

  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) throw new Error("Not a file");
    res.writeHead(200, { "content-type": mimeTypes[path.extname(filePath)] || "application/octet-stream" });
    createReadStream(filePath).pipe(res);
  } catch {
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    res.end("Not found");
  }
}

const server = http.createServer(async (req, res) => {
  if (req.method === "POST" && req.url === "/api/analyze") {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 16_000) req.destroy();
    });
    req.on("end", async () => {
      try {
        const { url } = JSON.parse(body || "{}");
        const result = await analyze(url);
        sendJson(res, 200, result);
      } catch (error) {
        sendJson(res, 400, { error: error.message || "Unable to analyze URL." });
      }
    });
    return;
  }

  if (req.method === "GET") {
    await serveStatic(req, res);
    return;
  }

  res.writeHead(405);
  res.end("Method not allowed");
});

server.listen(PORT, () => {
  console.log(`Cyber URL Analyzer running at http://localhost:${PORT}`);
});
