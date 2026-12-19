/* Different Chapters unlock shell.
   Password mode: username "eshu" + password -> PBKDF2 -> AES-GCM key.
   Link mode: the secret arrives in the #k= URL fragment (never sent to
   the server) and is used the same way. The derived key lives only in
   sessionStorage for this tab and in the service worker's memory. */
"use strict";

const $ = (s) => document.querySelector(s);
const USERNAME = "eshu";
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function progress(pct, line) {
  $("#barFill").style.width = pct + "%";
  if (line) $("#progressLine").textContent = line;
}
function fail(msg) {
  $("#msg").textContent = msg;
  const card = $("#card");
  card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake");
  progress(0, "");
  const btn = $("#btn");
  if (btn) btn.disabled = false;
}

async function deriveKey(material, salt, iterations) {
  const base = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(material), "PBKDF2", false, ["deriveBits"]);
  return crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, 256);
}

async function fetchMeta() {
  return (await fetch("meta.json", { cache: "no-store" })).json();
}
async function tryOpen(keyBits, meta) {
  const indexCipher = await (await fetch("payload/index.bin")).arrayBuffer();
  const key = await crypto.subtle.importKey("raw", keyBits, "AES-GCM", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(meta.indexIv) }, key, indexCipher);
  return JSON.parse(new TextDecoder().decode(plain));
}

async function handToWorker(keyB64, index) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const reg = await navigator.serviceWorker.getRegistration();
    const target = navigator.serviceWorker.controller || reg?.active || reg?.waiting || reg?.installing;
    if (target) {
      const ok = await new Promise((resolve) => {
        const channel = new MessageChannel();
        const timer = setTimeout(() => resolve(false), 6000);
        channel.port1.onmessage = (e) => { clearTimeout(timer); resolve(!!e.data.ok); };
        try { target.postMessage({ type: "unlock", keyB64, index }, [channel.port2]); }
        catch { clearTimeout(timer); resolve(false); }
      });
      if (ok) return true;
    }
    await new Promise((r) => setTimeout(r, 700));
  }
  return false;
}

async function enter(keyBits, index) {
  const keyB64 = b64(keyBits);
  sessionStorage.setItem("chapters-key", keyB64);
  sessionStorage.setItem("chapters-index", JSON.stringify(index));
  sessionStorage.setItem("chapters-inside", "1");
  progress(100, "gate khul gaya ✦");
  const ok = await handToWorker(keyB64, index);
  if (!ok) {
    const tries = Number(sessionStorage.getItem("chapters-enter-tries") || 0);
    if (tries < 2) {
      sessionStorage.setItem("chapters-enter-tries", String(tries + 1));
      progress(90, "darwaza phir se khol raha hu…");
      setTimeout(() => location.reload(), 500);
      return;
    }
    fail("kuch atak gaya… page dobara kholo");
    return;
  }
  sessionStorage.removeItem("chapters-enter-tries");
  const next = sessionStorage.getItem("chapters-next") || "index.html";
  sessionStorage.removeItem("chapters-next");
  setTimeout(() => location.replace(next), 350);
}

async function boot() {
  if (!("serviceWorker" in navigator) || !crypto.subtle) {
    fail("ye browser taala nahi khol payega — naya browser try karo");
    return;
  }
  await navigator.serviceWorker.register("sw.js");
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    if (!sessionStorage.getItem("chapters-sw-boot")) {
      sessionStorage.setItem("chapters-sw-boot", "1");
      location.reload();
      return;
    }
  }
  const here = location.pathname.split("/").pop() || "index.html";
  if (here !== "index.html" && here !== "") sessionStorage.setItem("chapters-next", here);

  let meta;
  try { meta = await fetchMeta(); }
  catch { fail("ye duniya abhi taiyaar nahi hai… thodi der baad aao"); return; }

  // Resume an unlocked tab session.
  const savedKey = sessionStorage.getItem("chapters-key");
  if (savedKey) {
    progress(40, "ticket check ho raha hai…");
    try {
      const bits = unb64(savedKey).buffer;
      const index = await tryOpen(bits, meta);
      await enter(bits, index);
      return;
    } catch {
      sessionStorage.removeItem("chapters-key");
      sessionStorage.removeItem("chapters-index");
      sessionStorage.removeItem("chapters-inside");
      progress(0, "");
    }
  }

  if (meta.mode === "link") {
    $("#form").style.display = "none";
    $("#sub").textContent = "Ye gate sirf khaas link se khulta hai.";
    const match = location.hash.match(/[#&]k=([^&]+)/);
    if (!match) {
      fail("ye link adhoora hai… poora link kholo");
      return;
    }
    try {
      progress(35, "ticket check ho raha hai…");
      const secret = decodeURIComponent(match[1]);
      const bits = await deriveKey("different-chapters-link\n" + secret, unb64(meta.salt), meta.iter);
      progress(70, "gate khul raha hai…");
      const index = await tryOpen(bits, meta);
      history.replaceState(null, "", location.pathname + location.search);
      await enter(bits, index);
    } catch {
      fail("ye link nahi chala… poora link dobara kholo");
    }
    return;
  }

  $("#form").style.display = "";
  $("#form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const user = $("#user").value.trim().toLowerCase();
    const pass = $("#pass").value;
    $("#btn").disabled = true;
    if (user !== USERNAME) { fail("ye naam nahi hai… ek baar aur socho"); return; }
    if (!pass) { fail("chabi toh daalo"); return; }
    try {
      progress(25, "chabi ghuma raha hu…");
      const bits = await deriveKey(user + "\n" + pass, unb64(meta.salt), meta.iter);
      progress(65, "ticket check ho raha hai…");
      const index = await tryOpen(bits, meta);
      progress(90, "gate khul raha hai…");
      await enter(bits, index);
    } catch {
      fail("ye chabi nahi lagi… ek baar aur socho");
    }
  });
}

boot();
