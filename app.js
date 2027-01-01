const $ = id => document.getElementById(id);
const enc = s => new TextEncoder().encode(s);
const dec = b => new TextDecoder().decode(b);
const toB64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64u = str => Uint8Array.from(atob(str.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const escHtml = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// ==========================================
// 1. CONSTANTS & NIST P-256 CURVE PARAMETERS
// ==========================================
const P256_P = BigInt("0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
const P256_N = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const P256_B = BigInt("0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");

const CHALLENGE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 unambiguous chars
const CHALLENGE_TTL_MS = 60000;
const USER_REGEX = /^[a-z0-9_]{3,24}$/;
const B64U_P256_COORD_REGEX = /^[A-Za-z0-9_-]{43}$/;
const B64U_IV_REGEX = /^[A-Za-z0-9_-]{16}$/;
const B64U_CT_REGEX = /^[A-Za-z0-9_-]{16,128}$/;

// Simulated per-server public key databases:
const serverDB = new Map([
  ["https://bank.example", new Map()], // S1: 2 pre-enrolled demo users
  ["https://mail.example", new Map()]  // S2: empty (0 users)
]);

const SERVER_LABELS = {
  "https://bank.example": "1 (S1)",
  "https://mail.example": "2 (S2)",
  "https://bank-phish.example": "3 (S3)",
  "http://bank.example": "4 (S4)"
};

let activeChallenge = null; // { origin, user, code, expiresAt }
let ttlInterval = null;
let demoPaperWords = "";
let derivedKey = null; // { origin, user } of the public key shown on D2
let pastedUser = null; // username the key pasted into D1 was derived for

// ==========================================
// 2. MESSAGES & UI HELPERS
// ==========================================
function notify(type, html) {
  const box = $("statusBar");
  const cls = (type === "wrn" || type === "err") ? type : "ok";
  box.className = "msg-box " + cls;
  box.innerHTML = html;
}

function scrollSmoothTo(id, blockPos = "center") {
  const el = $(id);
  if (el) el.scrollIntoView({ behavior: "smooth", block: blockPos });
}

function setSeedVisibility(visible) {
  $("d2Seed").type = visible ? "text" : "password";
  $("btnToggleD2Seed").className = "alt " + (visible ? "eye-open" : "eye-safe");
}

function clearTransientOutputs() {
  $("d2LoginOutput").hidden = true;
  $("d2VerifyBanner").textContent = "";
  $("d2CodeBox").className = "big-code";
  $("d2CodeBox").textContent = "--------";
  $("btnCopyCodeToD1").hidden = true;

  $("d2PubOutput").hidden = true;
  $("d2PubOutText").value = "";
  derivedKey = null;
}

function setActiveModeUI(mode) {
  const isLogin = mode === "login";
  $("btnShowLogin").classList.toggle("mode-active", isLogin);
  $("btnShowRegister").classList.toggle("mode-active", !isLogin);
  $("tabD2Login").classList.toggle("mode-active", isLogin);
  $("tabD2Register").classList.toggle("mode-active", !isLogin);

  $("panelD2Login").hidden = !isLogin;
  $("panelD2Register").hidden = isLogin;
}

function stopChallengeTimer() {
  if (ttlInterval) {
    clearInterval(ttlInterval);
    ttlInterval = null;
  }
  $("ttlBadge").hidden = true;
}

function startChallengeTimer() {
  stopChallengeTimer();
  const badge = $("ttlBadge");
  badge.hidden = false;

  const tick = () => {
    if (!activeChallenge) {
      stopChallengeTimer();
      return;
    }
    const secLeft = Math.max(0, Math.ceil((activeChallenge.expiresAt - Date.now()) / 1000));
    badge.textContent = secLeft + "s";
    if (secLeft <= 0) {
      clearD1LoginPanel();
      notify("err", "⌛ Challenge expired (60s TTL). 👆 Click <strong>Sign In</strong> to request a new one.");
    }
  };
  tick();
  ttlInterval = setInterval(tick, 500);
}

function clearD1LoginPanel() {
  activeChallenge = null;
  stopChallengeTimer();
  $("d1QrOut").value = "";
  $("d1CodeIn").value = "";
  $("qrVisual").innerHTML = "";
  $("d1LoginPanel").hidden = true;
}

function clearD1RegisterPanel() {
  $("regUser").value = "";
  $("regPubKey").value = "";
  pastedUser = null;
  $("d1RegisterPanel").hidden = true;
}

function refreshUserSelectAndInspector() {
  const origin = $("d1Origin").value;
  const sel = $("d1UserSelect");
  sel.innerHTML = "";

  $("lblSrvTag").textContent = SERVER_LABELS[origin] || "1 (S1)";
  $("lblInspectorUrl").textContent = origin;

  // S4: Unencrypted HTTP
  if (!origin.startsWith("https://")) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "— Blocked (Unencrypted HTTP) —";
    sel.appendChild(opt);
    $("s1Inspector").textContent = "Unencrypted HTTP rejected: the server strictly requires HTTPS.";
    return;
  }

  // S3: Phishing Relay (holds 0 keys of its own; forwards live requests to S1)
  if (origin.includes("phish")) {
    const s1Users = serverDB.get("https://bank.example");
    if (!s1Users || s1Users.size === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "— No target users on S1 —";
      sel.appendChild(opt);
    } else {
      for (const uname of s1Users.keys()) {
        const opt = document.createElement("option");
        opt.value = uname;
        opt.textContent = uname + " (S1 target)";
        sel.appendChild(opt);
      }
    }
    $("s1Inspector").textContent =
      "0 keys stored on S3.\n\n" +
      "⚠️ This attacker server did NOT steal S1's keys: it acts as a live Phishing Relay " +
      "forwarding your login request to S1 (https://bank.example).";
    return;
  }

  // S1 / S2: Legitimate servers
  const usersMap = serverDB.get(origin);
  if (!usersMap || usersMap.size === 0) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "— No registered users —";
    sel.appendChild(opt);
    $("s1Inspector").textContent = `Empty — 0 registered users on ${origin}.`;
    return;
  }

  const lines = [];
  for (const [uname, jwk] of usersMap.entries()) {
    const opt = document.createElement("option");
    opt.value = uname;
    opt.textContent = uname;
    sel.appendChild(opt);
    lines.push(`• user: ${uname}\n  pub.x: ${jwk.x.slice(0, 24)}...\n  pub.y: ${jwk.y.slice(0, 24)}...`);
  }
  $("s1Inspector").textContent = lines.join("\n\n");
}

// ==========================================
// 3. BIP-39 SEED GENERATION (12 WORDS)
// ==========================================
// Fail closed: without the full 2048-word list nothing is generated or accepted.
function getWordlist() {
  if (typeof BIP39_EN !== "undefined" && Array.isArray(BIP39_EN) && BIP39_EN.length === 2048) {
    return BIP39_EN;
  }
  return null;
}

// BIP-39, 12 words: 128 bits of entropy + 4 checksum bits (first bits of SHA-256).
async function entropyToPhrase(entropy) {
  const words = getWordlist();
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", entropy));
  let bits = 0n;
  for (const b of entropy) bits = (bits << 8n) | BigInt(b);
  bits = (bits << 4n) | BigInt(hash[0] >> 4);
  const chosen = [];
  for (let i = 11; i >= 0; i--) chosen.push(words[Number((bits >> BigInt(i * 11)) & 2047n)]);
  return chosen.join(" ");
}

async function generateBip39Phrase() {
  if (!getWordlist()) throw new Error("BIP-39 wordlist not loaded");
  return entropyToPhrase(crypto.getRandomValues(new Uint8Array(16)));
}

async function normalizeSeed(raw) {
  const list = getWordlist();
  if (!list || typeof raw !== "string" || raw.length > 300) return null;
  const words = raw.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length !== 12) return null;

  let bits = 0n;
  for (const w of words) {
    const idx = list.indexOf(w);
    if (idx < 0) return null;
    bits = (bits << 11n) | BigInt(idx);
  }
  let tmp = bits >> 4n;
  const entropy = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    entropy[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  const phrase = words.join(" ");
  return (await entropyToPhrase(entropy)) === phrase ? phrase : null;
}

// ==========================================
// 4. P-256 CRYPTOGRAPHY & STRICT INPUT/KEY VALIDATION
// ==========================================
async function deriveP256FromSeed(seedPhrase, origin, user) {
  const cleanUser = user.trim().toLowerCase();
  const baseKey = await crypto.subtle.importKey("raw", enc(seedPhrase), "PBKDF2", false, ["deriveBits"]);

  const rawBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc(`SLO-v1|${origin}|${cleanUser}`),
      iterations: 200000,
      hash: "SHA-256"
    },
    baseKey,
    384
  );

  let scalarBig = 0n;
  for (const b of new Uint8Array(rawBits)) scalarBig = (scalarBig << 8n) | BigInt(b);
  scalarBig = (scalarBig % (P256_N - 1n)) + 1n;

  const privBytes = new Uint8Array(32);
  let tmp = scalarBig;
  for (let i = 31; i >= 0; i--) {
    privBytes[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }

  const pkcs8Header = new Uint8Array([
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20
  ]);
  const pkcs8 = new Uint8Array(pkcs8Header.length + 32);
  pkcs8.set(pkcs8Header);
  pkcs8.set(privBytes, pkcs8Header.length);

  const extractablePriv = await crypto.subtle.importKey(
    "pkcs8", pkcs8.buffer, { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]
  );
  const jwk = await crypto.subtle.exportKey("jwk", extractablePriv);
  const publicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true };
  delete jwk.d;

  const privKey = await crypto.subtle.importKey(
    "pkcs8", pkcs8.buffer, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]
  );

  return { privKey, publicJwk };
}

async function deriveEciesAesKey(sharedBits, origin, user, epk, usage) {
  const hkdfBase = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  const info = enc(`SLO-v1-ECIES|${origin}|${user.trim().toLowerCase()}|${epk.x}|${epk.y}`);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    [usage]
  );
}

function bytesToBigInt(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

async function validatePublicJwkOnServer(rawText) {
  if (typeof rawText !== "string" || rawText.length > 600) {
    return { ok: false, error: "Invalid Public Key payload size." };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: "Invalid JSON format. Paste the Public Key generated on D2." };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "Public Key must be a valid JSON object." };
  }
  if (Object.prototype.hasOwnProperty.call(parsed, "__proto__") || Object.prototype.hasOwnProperty.call(parsed, "constructor")) {
    return { ok: false, error: "Rejected disallowed JSON properties." };
  }
  if (parsed.d !== undefined) {
    return { ok: false, error: "🚨 REJECTED! Payload contains a private key ('d'). The server accepts Public Keys only." };
  }
  if (
    parsed.kty !== "EC" ||
    parsed.crv !== "P-256" ||
    typeof parsed.x !== "string" ||
    typeof parsed.y !== "string" ||
    !B64U_P256_COORD_REGEX.test(parsed.x) ||
    !B64U_P256_COORD_REGEX.test(parsed.y)
  ) {
    return { ok: false, error: "Key must be an EC NIST P-256 key with valid 32-byte base64url 'x' and 'y' coordinates." };
  }

  let xBytes, yBytes;
  try {
    xBytes = fromB64u(parsed.x);
    yBytes = fromB64u(parsed.y);
  } catch {
    return { ok: false, error: "Invalid base64url encoding in 'x' or 'y'." };
  }

  if (xBytes.length !== 32 || yBytes.length !== 32) {
    return { ok: false, error: "P-256 coordinates must be exactly 32 bytes each." };
  }

  const x = bytesToBigInt(xBytes);
  const y = bytesToBigInt(yBytes);
  if (x <= 0n || x >= P256_P || y <= 0n || y >= P256_P) {
    return { ok: false, error: "Coordinates out of valid NIST P-256 prime field range." };
  }

  const mod = v => ((v % P256_P) + P256_P) % P256_P;
  const lhs = mod(y * y);
  const rhs = mod(x * x * x - 3n * x + P256_B);
  if (lhs !== rhs) {
    return { ok: false, error: "🚨 Invalid point: coordinates (x, y) do not lie on the NIST P-256 curve." };
  }

  const cleanJwk = { kty: "EC", crv: "P-256", x: parsed.x, y: parsed.y, ext: true };
  try {
    await crypto.subtle.importKey("jwk", cleanJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    return { ok: false, error: "WebCrypto rejected the Public Key." };
  }

  return { ok: true, jwk: cleanJwk };
}

function parseAndValidateQrPayload(rawQr) {
  if (typeof rawQr !== "string" || rawQr.length > 2048) return null;
  let qr;
  try {
    qr = JSON.parse(rawQr);
  } catch {
    return null;
  }
  if (!qr || typeof qr !== "object" || Array.isArray(qr)) return null;
  if (typeof qr.origin !== "string" || qr.origin.length > 120) return null;

  let parsedUrl;
  try {
    parsedUrl = new URL(qr.origin);
  } catch {
    return null;
  }
  if (parsedUrl.protocol !== "https:" || parsedUrl.origin !== qr.origin) return null;

  if (typeof qr.user !== "string" || !USER_REGEX.test(qr.user.trim().toLowerCase())) return null;
  if (!qr.epk || typeof qr.epk !== "object" || Array.isArray(qr.epk)) return null;
  if (!B64U_P256_COORD_REGEX.test(qr.epk.x || "") || !B64U_P256_COORD_REGEX.test(qr.epk.y || "")) return null;
  if (typeof qr.iv !== "string" || !B64U_IV_REGEX.test(qr.iv)) return null;
  if (typeof qr.ct !== "string" || !B64U_CT_REGEX.test(qr.ct)) return null;

  return {
    origin: qr.origin,
    user: qr.user.trim().toLowerCase(),
    epk: { x: qr.epk.x, y: qr.epk.y },
    iv: qr.iv,
    ct: qr.ct
  };
}

// ==========================================
// 5. VISUAL QR RENDERER (SEPARATED SQUARES)
// ==========================================
async function renderVisualQR(text) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", enc(text)));
  const grid = $("qrVisual");
  grid.innerHTML = "";
  const size = 13;
  const isFinder = (r, c) => (r < 3 && c < 3) || (r < 3 && c >= size - 3) || (r >= size - 3 && c < 3);

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      let dark = false;
      if (isFinder(r, c)) {
        const lr = r < 3 ? r : r - (size - 3);
        const lc = c < 3 ? c : c - (size - 3);
        dark = lr === 0 || lr === 2 || lc === 0 || lc === 2 || (lr === 1 && lc === 1);
      } else {
        const idx = (r * size + c) % 256;
        dark = ((hash[idx >> 3] >> (idx & 7)) & 1) === 1;
      }
      const cell = document.createElement("div");
      cell.className = "qr-cell" + (dark ? "" : " w");
      grid.appendChild(cell);
    }
  }
}

// ==========================================
// 6. BROWSER D1: URL, SIGN IN & REGISTER
// ==========================================
$("d1Origin").onchange = () => {
  clearD1LoginPanel();
  clearD1RegisterPanel();
  clearTransientOutputs();
  refreshUserSelectAndInspector();

  const origin = $("d1Origin").value;
  if (!origin.startsWith("https://")) {
    notify("err", "🚨 <strong>Unencrypted HTTP blocked:</strong> sign-in and registration are disabled without HTTPS.");
  } else if (origin.includes("phish")) {
    setActiveModeUI("login");
    notify("wrn", "⚠️ <strong>Phishing site (S3):</strong> click <em>Sign In</em> to see D1 inject the fake origin and D2 fail to decrypt.");
  } else if (serverDB.get(origin).size === 0) {
    setActiveModeUI("register");
    notify("wrn", `ℹ️ <strong>${escHtml(origin)}</strong> is empty (0 users). Check Server Internal Data above or click <strong>Register</strong>.`);
  } else {
    setActiveModeUI("login");
    notify("ok", `Active site: <strong>${escHtml(origin)}</strong>. Choose a user and click <strong>Sign In</strong> or <strong>Register</strong>.`);
  }
};

$("d1UserSelect").onchange = () => {
  clearD1LoginPanel();
  clearTransientOutputs();
};

$("btnShowLogin").onclick = async () => {
  clearD1RegisterPanel();
  clearTransientOutputs();
  setActiveModeUI("login");

  const origin = $("d1Origin").value;
  const user = $("d1UserSelect").value;

  if (!origin.startsWith("https://")) {
    clearD1LoginPanel();
    return notify("err", "🚨 Blocked: unencrypted HTTP connection.");
  }
  if (!user) {
    clearD1LoginPanel();
    return notify("wrn", "⚠️ No users registered on this server yet. Click <strong>Register</strong> first.");
  }

  const serverTargetOrigin = origin.includes("phish") ? "https://bank.example" : origin;
  const pubJwk = serverDB.get(serverTargetOrigin)?.get(user);
  if (!pubJwk) {
    clearD1LoginPanel();
    return notify("err", "❌ User not found on server.");
  }

  const rnd = new Uint8Array(8);
  crypto.getRandomValues(rnd);
  const code = Array.from(rnd, b => CHALLENGE_ALPHABET[b % CHALLENGE_ALPHABET.length]).join("");

  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const userPub = await crypto.subtle.importKey("jwk", pubJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const sharedBits = await crypto.subtle.deriveBits({ name: "ECDH", public: userPub }, eph.privateKey, 256);
  const ephJwk = await crypto.subtle.exportKey("jwk", eph.publicKey);
  const epk = { x: ephJwk.x, y: ephJwk.y };

  const aesKey = await deriveEciesAesKey(sharedBits, serverTargetOrigin, user, epk, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc(`${serverTargetOrigin}|${user}`) },
    aesKey,
    enc(code)
  );

  activeChallenge = { origin: serverTargetOrigin, user, code, expiresAt: Date.now() + CHALLENGE_TTL_MS };
  startChallengeTimer();

  const qrPayload = JSON.stringify({ origin, user, epk, iv: toB64u(iv), ct: toB64u(ct) });
  $("d1QrOut").value = qrPayload;
  await renderVisualQR(qrPayload);
  $("d1CodeIn").value = "";
  $("d1LoginPanel").hidden = false;

  notify("wrn", `📲 Challenge ready for <strong>${escHtml(user)}</strong> (60s TTL). Click the yellow <strong>Simulate Camera</strong> button.`);
};

$("btnScanToD2").onclick = () => {
  if (!$("d1QrOut").value) return;
  clearTransientOutputs();
  setActiveModeUI("login");
  $("d2QrIn").value = $("d1QrOut").value;
  $("btnDecryptD2").disabled = false;
  notify("ok", "📷 QR sent to D2. 👇 Enter your 12-word seed and click <strong>Derive P-256 Private Key in RAM &amp; Decrypt</strong>.");
  scrollSmoothTo("d2Section");
};

$("btnVerifyLogin").onclick = () => {
  const rawTyped = $("d1CodeIn").value.trim().toUpperCase();
  const validFormat = /^[A-Z0-9]{8}$/.test(rawTyped);
  const valid = Boolean(
    validFormat &&
    activeChallenge &&
    Date.now() <= activeChallenge.expiresAt &&
    rawTyped === activeChallenge.code
  );
  const loggedUser = activeChallenge?.user || "";

  clearD1LoginPanel();
  clearTransientOutputs();

  if (valid) {
    notify("ok", `🎉 <strong>ACCESS GRANTED to ${escHtml(loggedUser)}!</strong> Challenge burned and D1 cleared all challenge data.`);
  } else {
    notify("err", "❌ Invalid or expired code. Challenge burned for security; click <strong>Sign In</strong> to generate a new one.");
  }
  scrollSmoothTo("messageSection");
};

$("btnShowRegister").onclick = () => {
  clearD1LoginPanel();
  clearTransientOutputs();
  const origin = $("d1Origin").value;

  if (!origin.startsWith("https://")) {
    clearD1RegisterPanel();
    return notify("err", "🚨 Blocked: cannot register over unencrypted HTTP.");
  }
  if (origin.includes("phish")) {
    clearD1RegisterPanel();
    return notify("err", "🚨 You are on a simulated phishing site (S3). Pick S1 or S2 to register a legitimate account.");
  }

  setActiveModeUI("register");
  $("d1RegisterPanel").hidden = false;
  $("d2RegOrigin").value = origin;
  notify("wrn", "📝 Enter a new username and paste its Public Key. 👇 You can derive it below in <strong>D2 → Create Account</strong>.");
};

$("btnConfirmRegister").onclick = async () => {
  const origin = $("d1Origin").value;
  if (!origin.startsWith("https://") || origin.includes("phish")) {
    return notify("err", "🚨 Invalid origin for registration.");
  }

  const rawUser = $("regUser").value.trim().toLowerCase();
  if (!USER_REGEX.test(rawUser)) {
    return notify("err", "❌ Invalid username. Use 3–24 chars: lowercase <code>a-z</code>, <code>0-9</code>, and <code>_</code> only.");
  }

  const usersMap = serverDB.get(origin);
  if (usersMap.has(rawUser)) {
    return notify("err", `🚫 Username <strong>${escHtml(rawUser)}</strong> already exists on this server. Try another username (overwriting existing accounts is blocked).`);
  }

  const check = await validatePublicJwkOnServer($("regPubKey").value.trim());
  if (!check.ok) {
    return notify("err", `❌ ${escHtml(check.error)}`);
  }

  usersMap.set(rawUser, check.jwk);
  clearD1RegisterPanel();
  clearTransientOutputs();
  refreshUserSelectAndInspector();
  $("d1UserSelect").value = rawUser;
  setActiveModeUI("login");

  notify("ok", `✅ <strong>User ${escHtml(rawUser)} registered on ${escHtml(origin)}!</strong> Server validated the P-256 curve and stored the Public Key only. You can now click <strong>Sign In</strong>.`);
};

// ==========================================
// 7. OFFLINE AUTHENTICATOR D2
// ==========================================
$("tabD2Login").onclick = () => {
  clearD1RegisterPanel();
  clearTransientOutputs();
  setActiveModeUI("login");
  notify("ok", "🔑 <strong>Decrypt Login</strong> mode active. Request a QR in D1 or decrypt a scanned QR below.");
};

$("tabD2Register").onclick = () => {
  clearD1LoginPanel();
  clearTransientOutputs();
  const origin = $("d1Origin").value;
  if (origin.startsWith("https://") && !origin.includes("phish")) {
    $("d2RegOrigin").value = origin;
  }
  setActiveModeUI("register");
  notify("wrn", "📝 <strong>Create Account</strong> mode active. Verify Website &amp; Username carefully before deriving your Public Key.");
};

$("btnToggleD2Seed").onclick = () => {
  setSeedVisibility($("d2Seed").type === "password");
};

$("btnFillDemoSeed").onclick = () => {
  $("d2Seed").value = demoPaperWords;
  notify("ok", "📝 Demo seed loaded into D2 (will be cleared after the operation finishes).");
};

$("btnNewRandomSeed").onclick = async () => {
  const fresh = await generateBip39Phrase();
  $("d2Seed").value = fresh;
  setSeedVisibility(true);
  notify("wrn", "🎲 Generated 12 new words on D2. <strong>Write them down first</strong>. Use them in <strong>Create Account</strong> for a new user (initial demo users use <em>Demo Seed</em>).");
};

$("btnDecryptD2").onclick = async () => {
  const seed = await normalizeSeed($("d2Seed").value);
  if (!seed) return notify("err", "❌ Invalid seed: enter 12 BIP-39 words with a valid checksum, or tap Demo Seed.");

  const qr = parseAndValidateQrPayload($("d2QrIn").value);
  if (!qr) {
    return notify("err", "❌ Invalid or malformed QR payload on D2.");
  }

  const outBox = $("d2LoginOutput");
  const banner = $("d2VerifyBanner");
  const codeBox = $("d2CodeBox");
  const copyBtn = $("btnCopyCodeToD1");

  outBox.hidden = false;
  banner.className = "msg-box ok";
  banner.innerHTML = `🔍 Authorizing: <strong>${escHtml(qr.origin)}</strong> · User: <strong>${escHtml(qr.user)}</strong>`;

  try {
    let kp = await deriveP256FromSeed(seed, qr.origin, qr.user);
    const ephPub = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: qr.epk.x, y: qr.epk.y },
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
    const sharedBits = await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, kp.privKey, 256);
    kp = null;

    const aesKey = await deriveEciesAesKey(sharedBits, qr.origin, qr.user, qr.epk, "decrypt");
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64u(qr.iv), additionalData: enc(`${qr.origin}|${qr.user}`) },
      aesKey,
      fromB64u(qr.ct)
    );

    $("d2Seed").value = "";
    setSeedVisibility(false);
    $("d2QrIn").value = "";
    $("btnDecryptD2").disabled = true;

    codeBox.className = "big-code";
    codeBox.textContent = dec(plain);
    copyBtn.hidden = false;

    notify("ok", "✅ Decrypted &amp; <strong>D2 inputs cleared</strong>! 👇 Click <strong>Copy Code to D1</strong> below.");
    scrollSmoothTo("d2LoginOutput", "nearest");
  } catch {
    $("d2Seed").value = "";
    setSeedVisibility(false);
    $("d2QrIn").value = "";
    $("btnDecryptD2").disabled = true;

    banner.className = "msg-box err";
    codeBox.className = "big-code blocked";
    codeBox.textContent = "DECRYPTION FAILED";
    copyBtn.hidden = true;

    notify("err", `❌ <strong>Decryption failed:</strong> wrong seed, username, or origin mismatch (D2 derived the key for <code>${escHtml(qr.origin)}</code>). Seed cleared from D2.`);
    scrollSmoothTo("d2LoginOutput", "nearest");
  }
};

$("btnCopyCodeToD1").onclick = () => {
  const code = $("d2CodeBox").textContent.trim();
  if (/^[A-Z0-9]{8}$/.test(code)) {
    $("d1CodeIn").value = code;
    notify("ok", "📋 Code pasted into D1. 👆 Click <strong>Submit Answer</strong> above.");
    scrollSmoothTo("d1LoginPanel");
  }
};

$("btnD2GenPub").onclick = async () => {
  const seed = await normalizeSeed($("d2Seed").value);
  if (!seed) return notify("err", "❌ Invalid seed: enter 12 BIP-39 words with a valid checksum, or tap New 12 Words / Demo Seed.");

  const origin = $("d2RegOrigin").value;
  const user = $("d2RegUser").value.trim().toLowerCase();
  if (!USER_REGEX.test(user)) {
    return notify("err", "❌ Invalid username on D2. Use 3–24 chars: <code>a-z</code>, <code>0-9</code>, and <code>_</code> only.");
  }

  let kp = await deriveP256FromSeed(seed, origin, user);
  const pubJson = JSON.stringify(kp.publicJwk);
  kp = null;

  $("d2Seed").value = "";
  setSeedVisibility(false);
  $("d2PubOutText").value = pubJson;
  derivedKey = { origin, user };
  $("d2PubOutput").hidden = false;

  notify("ok", `🗝️ Public Key derived for <strong>${escHtml(user)}</strong> on <strong>${escHtml(origin)}</strong> (seed cleared, key references dropped). 👇 Click <strong>Copy Public Key to D1</strong>.`);
  scrollSmoothTo("d2PubOutput", "nearest");
};

// A derived key is only valid for the exact website + username it was derived for.
function discardDerivedKey() {
  if (!derivedKey) return;
  clearTransientOutputs();
  notify("wrn", "⚠️ Website or username changed: derive the Public Key again.");
}
$("d2RegUser").oninput = discardDerivedKey;
$("d2RegOrigin").onchange = discardDerivedKey;

$("regUser").oninput = () => {
  if (pastedUser && $("regUser").value.trim().toLowerCase() !== pastedUser) {
    $("regPubKey").value = "";
    pastedUser = null;
    notify("wrn", "⚠️ Username changed: derive a new Public Key on D2 for this username.");
  }
};

// Manual paste of the QR payload also enables decryption.
$("d2QrIn").oninput = () => {
  $("btnDecryptD2").disabled = !$("d2QrIn").value.trim();
};

$("btnCopyPubToD1").onclick = () => {
  const pubText = $("d2PubOutText").value.trim();
  if (!pubText || !derivedKey) return;
  const { origin: regOrigin, user: regUser } = derivedKey;

  $("d1Origin").value = regOrigin;
  refreshUserSelectAndInspector();
  clearD1LoginPanel();
  clearTransientOutputs();
  setActiveModeUI("register");
  $("d1RegisterPanel").hidden = false;
  $("regUser").value = regUser;
  $("regPubKey").value = pubText;
  pastedUser = regUser;
  $("d2RegUser").value = "";

  notify("ok", "📋 Username and Public Key pasted into D1. 👆 Click <strong>Confirm Server Registration</strong> above.");
  scrollSmoothTo("d1RegisterPanel");
};

// ==========================================
// 8. INITIALIZATION & DEMO RESET
// ==========================================
async function seedInitialDemoServer() {
  serverDB.get("https://bank.example").clear();
  serverDB.get("https://mail.example").clear();

  demoPaperWords = await generateBip39Phrase();
  for (const uname of ["alex_personal", "alex_work"]) {
    const { publicJwk } = await deriveP256FromSeed(demoPaperWords, "https://bank.example", uname);
    serverDB.get("https://bank.example").set(uname, publicJwk);
  }
}

async function resetDemo() {
  clearD1LoginPanel();
  clearD1RegisterPanel();
  clearTransientOutputs();
  $("d2Seed").value = "";
  setSeedVisibility(false);
  $("d2QrIn").value = "";
  $("btnDecryptD2").disabled = true;
  $("d2RegUser").value = "";
  setActiveModeUI("login");

  $("d1Origin").value = "https://bank.example";
  await seedInitialDemoServer();
  refreshUserSelectAndInspector();

  notify("ok", "↻ Demo ready. 👆 Pick a user on <strong>bank.example</strong> and click <strong>Sign In</strong>, or switch to <strong>mail.example</strong> to test <strong>Register</strong>.");
}

$("btnResetDemo").onclick = resetDemo;

(async () => {
  if (!window.crypto.subtle) {
    return notify("err", "⚠️ Open this page over HTTPS or localhost to enable the Web Crypto API.");
  }
  if (!getWordlist()) {
    ["btnResetDemo", "btnNewRandomSeed", "btnFillDemoSeed", "btnD2GenPub", "btnShowLogin", "btnShowRegister"]
      .forEach(id => { $(id).disabled = true; });
    return notify("err", "🚨 <code>wordlist-en.js</code> did not load its 2048 words. Demo disabled: make sure the file is in the same folder and reload.");
  }
  await seedInitialDemoServer();
  refreshUserSelectAndInspector();
  setActiveModeUI("login");
})();
