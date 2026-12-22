/* Different Chapters service worker — the vault keeper.
   Holds the decryption key + file index ONLY in memory for this tab
   session. Serves decrypted pages/assets from the encrypted payload.
   Plain files (unlock shell, ciphertext chunks) pass through to the
   network, with ciphertext cached for speed.

   Stale-cache safety (the V1 -> V2 "taala nahi khula" bug): every
   encrypted build gets a fresh BUILD_ID injected by
   build_encrypted_github.py, and the ciphertext cache is named after
   it. A new build therefore never reads the previous build's cached
   chunks, old chapters-* caches are deleted on activate, a decrypt
   failure clears every cache and retries once with a fresh network
   fetch, and a navigation that still fails gets the unlock shell —
   never a bare black error page. */
"use strict";

// Replaced at encrypt time with a per-build id (see
// build_encrypted_github.py). The placeholder only survives if this
// template is served unbuilt, in which case a fixed dev name is used.
const BUILD_ID = "d4dbe559520ef0b7";
// NOTE: build_encrypted_github.py replaces every occurrence of the
// placeholder token, so "is this built?" must be tested without
// writing the token again (startsWith check below).
const IS_BUILT = !BUILD_ID.startsWith("__");
const PAYLOAD_CACHE = "chapters-payload-" + (IS_BUILT ? BUILD_ID : "dev");

let vaultKey = null;
let vaultIndex = null;
let vaultFingerprint = null;
const chunkCache = new Map();
const plainCache = new Map();
const PLAIN_FILES = new Set([
  "unlock.js", "keepalive.js", "favicon.svg", "meta.json", "README.md",
  ".nojekyll", "sw.js",
]);

const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

async function deleteStaleCaches(keepCurrent) {
  try {
    const names = await caches.keys();
    await Promise.all(names
      .filter((n) => n.startsWith("chapters-") &&
        (!keepCurrent || n !== PAYLOAD_CACHE))
      .map((n) => caches.delete(n)));
  } catch { /* cache cleanup is best-effort */ }
}

async function clearPayloadCaches() {
  chunkCache.clear();
  plainCache.clear();
  await deleteStaleCaches(false);
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil((async () => {
  // A new build must never inherit the previous build's ciphertext.
  await deleteStaleCaches(true);
  await self.clients.claim();
})()));

self.addEventListener("message", (e) => {
  const msg = e.data || {};
  if (msg.type === "unlock") {
    (async () => {
      try {
        // Reject a stale index from a previous build (e.g. keepalive
        // in an old tab re-handing the old index/key). Its offsets,
        // IVs and key belong to ciphertext that no longer exists.
        if (msg.index && msg.index.build &&
            IS_BUILT && msg.index.build !== BUILD_ID) {
          e.ports[0]?.postMessage({ ok: false, stale: true });
          return;
        }
        const fingerprint = JSON.stringify(msg.index);
        if (fingerprint !== vaultFingerprint) {
          // New index (new build or re-unlock): cached chunks/plain
          // files from the old index must not be reused.
          chunkCache.clear();
          plainCache.clear();
          vaultFingerprint = fingerprint;
        }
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
    vaultFingerprint = null;
    chunkCache.clear();
    plainCache.clear();
    caches.delete(PAYLOAD_CACHE);
    e.ports[0]?.postMessage({ ok: true });
  } else if (msg.type === "ping") {
    e.ports[0]?.postMessage({ ok: !!vaultKey });
  }
});

async function fetchChunk(name, fresh) {
  if (!fresh && chunkCache.has(name)) return chunkCache.get(name);
  const url = new URL("payload/" + name, self.registration.scope).href;
  const cache = await caches.open(PAYLOAD_CACHE);
  let res = fresh ? null : await cache.match(url);
  if (!res) {
    // no-store: the HTTP cache must never hand back a previous
    // build's ciphertext chunk; CacheStorage above is our cache.
    res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error("chunk " + name + " " + res.status);
    cache.put(url, res.clone());
  }
  const buf = await res.arrayBuffer();
  chunkCache.set(name, buf);
  return buf;
}

async function decryptFile(path, fresh) {
  if (!fresh && plainCache.has(path)) return plainCache.get(path);
  const entry = vaultIndex.files[path];
  const chunk = await fetchChunk(entry.chunk, fresh);
  const cipher = chunk.slice(entry.offset, entry.offset + entry.len);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64ToBytes(entry.iv) }, vaultKey, cipher);
  plainCache.set(path, plain);
  return plain;
}

function decryptedResponse(path, request, buf) {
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
}

/* The unlock shell, always fetched fresh. Served for navigations we
   cannot decrypt so the visitor lands on the pretty gate (where the
   secret link can be re-opened) instead of a bare error page. */
async function shellResponse() {
  try {
    const r = await fetch(
      new URL("index.html", self.registration.scope).href,
      { cache: "no-store" });
    if (!r.ok) throw new Error("shell " + r.status);
    return new Response(r.body, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    // Even the shell fetch failed (offline?): a small styled page
    // with a way back, never bare black text.
    return new Response(
      "<!doctype html><html lang=\"hi\"><meta charset=\"utf-8\">" +
      "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
      "<title>Different Chapters, Same Special Bond</title>" +
      "<body style=\"margin:0;min-height:100svh;display:grid;place-items:center;" +
      "font-family:Georgia,serif;color:#4c1d95;text-align:center;padding:24px;" +
      "background:linear-gradient(165deg,#f5f0ff,#fdf2f8 55%,#fff7ed)\">" +
      "<main><div style=\"font-size:52px\">💜</div>" +
      "<h1 style=\"font-style:italic\">Ek minute, Eshu…</h1>" +
      "<p>Darwaza thoda atak gaya hai. Poora khaas link dobara kholo, " +
      "sab theek ho jayega.</p>" +
      "<p><a href=\"index.html\" style=\"color:#db2777;font-weight:700\">" +
      "Dobara try karo</a></p></main></body></html>",
      {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
  }
}

async function serveDecrypted(path, request) {
  try {
    return decryptedResponse(path, request, await decryptFile(path, false));
  } catch {
    // Most likely stale ciphertext from a previous build. Drop every
    // cached chunk/plain file and retry once, straight from network.
    try {
      await clearPayloadCaches();
      return decryptedResponse(path, request, await decryptFile(path, true));
    } catch {
      if (request.mode === "navigate") return shellResponse();
      return new Response("", { status: 503 });
    }
  }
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
    // No vault (fresh visit, locked, or a new service worker that
    // lost the in-memory key): serve the unlock shell fresh from the
    // network so a stale cached shell/unlock.js pair can't strand
    // the visitor. The shell resumes the session or shows the gate.
    e.respondWith(shellResponse());
    return;
  }
  e.respondWith(new Response("", { status: 503 }));
});
