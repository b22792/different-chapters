/* Different Chapters service worker — the vault keeper.
   Holds the decryption key + file index ONLY in memory for this tab
   session. Serves decrypted pages/assets from the encrypted payload.
   Plain files (unlock shell, ciphertext chunks) pass through to the
   network, with ciphertext cached for speed. */
"use strict";

let vaultKey = null;
let vaultIndex = null;
const chunkCache = new Map();
const plainCache = new Map();
const PAYLOAD_CACHE = "chapters-payload-v1";
const PLAIN_FILES = new Set([
  "unlock.js", "keepalive.js", "favicon.svg", "meta.json", "README.md",
  ".nojekyll", "sw.js",
]);

const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("message", (e) => {
  const msg = e.data || {};
  if (msg.type === "unlock") {
    (async () => {
      try {
        vaultKey = await crypto.subtle.importKey(
          "raw", b64ToBytes(msg.keyB64), "AES-GCM", false, ["decrypt"]);
        vaultIndex = msg.index;
        e.ports[0]?.postMessage({ ok: true });
      } catch {
        e.ports[0]?.postMessage({ ok: false });
      }
    })();
  } else if (msg.type === "lock") {
    vaultKey = null;
    vaultIndex = null;
    chunkCache.clear();
    plainCache.clear();
    caches.delete(PAYLOAD_CACHE);
    e.ports[0]?.postMessage({ ok: true });
  } else if (msg.type === "ping") {
    e.ports[0]?.postMessage({ ok: !!vaultKey });
  }
});

async function fetchChunk(name) {
  if (chunkCache.has(name)) return chunkCache.get(name);
  const url = new URL("payload/" + name, self.registration.scope).href;
  const cache = await caches.open(PAYLOAD_CACHE);
  let res = await cache.match(url);
  if (!res) {
    res = await fetch(url);
    if (!res.ok) throw new Error("chunk " + name + " " + res.status);
    cache.put(url, res.clone());
  }
  const buf = await res.arrayBuffer();
  chunkCache.set(name, buf);
  return buf;
}

async function decryptFile(path) {
  if (plainCache.has(path)) return plainCache.get(path);
  const entry = vaultIndex.files[path];
  const chunk = await fetchChunk(entry.chunk);
  const cipher = chunk.slice(entry.offset, entry.offset + entry.len);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(entry.iv) }, vaultKey, cipher);
  plainCache.set(path, plain);
  return plain;
}

function serveDecrypted(path, request) {
  return decryptFile(path).then((buf) => {
    const mime = vaultIndex.files[path].mime;
    const range = request.headers.get("range");
    const headers = {
      "Content-Type": mime,
      "Cache-Control": "no-store",
      "Accept-Ranges": "bytes",
    };
    if (range) {
      const m = /bytes=(\d*)-(\d*)/.exec(range);
      if (m) {
        let start = m[1] === "" ? Math.max(0, buf.byteLength - Number(m[2])) : Number(m[1]);
        let end = m[1] === "" || m[2] === "" ? buf.byteLength - 1 : Math.min(Number(m[2]), buf.byteLength - 1);
        if (start > end) start = 0;
        headers["Content-Range"] = `bytes ${start}-${end}/${buf.byteLength}`;
        headers["Content-Length"] = String(end - start + 1);
        return new Response(buf.slice(start, end + 1), { status: 206, headers });
      }
    }
    headers["Content-Length"] = String(buf.byteLength);
    return new Response(buf, { status: 200, headers });
  }).catch(() => new Response("taala nahi khula", { status: 503 }));
}

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || e.request.method !== "GET") return;
  const scopePath = new URL(self.registration.scope).pathname;
  if (!url.pathname.startsWith(scopePath)) return;
  let rel = decodeURIComponent(url.pathname.slice(scopePath.length));
  if (rel === "") rel = "index.html";

  if (rel.startsWith("payload/") || PLAIN_FILES.has(rel)) return;

  const isNav = e.request.mode === "navigate";
  if (vaultKey && vaultIndex && vaultIndex.files[rel]) {
    e.respondWith(serveDecrypted(rel, e.request));
    return;
  }
  if (isNav) {
    if (rel === "index.html") return;
    e.respondWith(
      fetch(new URL("index.html", self.registration.scope).href)
        .then((r) => new Response(r.body, {
          status: 200,
          headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
        }))
    );
    return;
  }
  e.respondWith(new Response("", { status: 503 }));
});
