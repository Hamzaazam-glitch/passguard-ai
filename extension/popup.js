const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";
const ALL = UPPER + LOWER + DIGITS + SYMBOLS;
const WORDS = [
  "amber", "anchor", "atlas", "badge", "bamboo", "beacon", "bison", "blade",
  "breeze", "bridge", "canyon", "carbon", "cedar", "cipher", "citadel", "cloud",
  "cobalt", "comet", "copper", "coral", "crater", "crest", "dagger", "delta",
  "drift", "dynamo", "eagle", "ember", "falcon", "fiber", "flint", "forest",
];
const WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx"];
const WEAK = new Set([
  "password", "admin", "letmein", "qwerty", "welcome", "123456",
  "12345678", "abc123", "passw0rd", "asdfgh", "zxcvbn",
]);

let mode = "random";
let currentGenerated = "";

function cryptoIndex(max) {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0xffffffff / max) * max;
  let r;
  do {
    crypto.getRandomValues(buf);
    r = buf[0];
  } while (r >= limit);
  return r % max;
}

function generateKey(length = 16) {
  const chars = [
    UPPER[cryptoIndex(UPPER.length)],
    LOWER[cryptoIndex(LOWER.length)],
    DIGITS[cryptoIndex(DIGITS.length)],
    SYMBOLS[cryptoIndex(SYMBOLS.length)],
  ];
  for (let i = 4; i < length; i += 1) chars.push(ALL[cryptoIndex(ALL.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = cryptoIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

function generatePassphrase(wordCount = 4) {
  const picked = [];
  while (picked.length < wordCount) {
    const w = WORDS[cryptoIndex(WORDS.length)];
    if (!picked.includes(w)) picked.push(w);
  }
  const num = 10 + cryptoIndex(90);
  return `${picked.join("-")}-${num}`;
}

function shannonBits(pw) {
  if (!pw) return 0;
  const counts = new Map();
  for (const c of pw) counts.set(c, (counts.get(c) || 0) + 1);
  let h = 0;
  for (const count of counts.values()) {
    const p = count / pw.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * pw.length * 10) / 10;
}

function normalizeLeet(pw) {
  return pw.toLowerCase().replace(/@/g, "a").replace(/0/g, "o").replace(/[1!]/g, "i").replace(/3/g, "e").replace(/\$/g, "s");
}

function analyzeLocal(pw) {
  if (!pw) return { score: 0, tone: "neutral", label: "Awaiting input", bits: 0, msg: "100% local Web Crypto & Shannon entropy check." };
  const notes = [];
  let score = 100;
  const lower = pw.toLowerCase();
  const stem = normalizeLeet(lower.replace(/[0-9!@#$%^&*]+$/g, ""));
  if (WEAK.has(lower) || WEAK.has(normalizeLeet(lower)) || WEAK.has(stem)) {
    notes.push("Common/leetspeak dictionary match");
    score -= 50;
  }
  if (pw.length < 8) { notes.push("Below 8 chars"); score -= 35; }
  else if (pw.length < 12) { notes.push("Under 12 chars"); score -= 15; }
  if (WALKS.some((w) => lower.includes(w))) { notes.push("Keyboard walk"); score -= 15; }
  const bits = shannonBits(pw);
  if (bits < 40) { notes.push("Low entropy"); score -= 15; }
  score = Math.max(0, Math.min(100, score));
  const tone = score < 60 ? "weak" : score < 80 ? "moderate" : "strong";
  const label = `${tone[0].toUpperCase()}${tone.slice(1)} (${score}/100)`;
  return { score, tone, label, bits, msg: notes.length ? notes.join(", ") : "Passes local complexity & entropy checks." };
}

const pwInput = document.getElementById("pw-input");
const scoreBadge = document.getElementById("score-badge");
const entropyReadout = document.getElementById("entropy-readout");
const findings = document.getElementById("findings");

pwInput.addEventListener("input", () => {
  const res = analyzeLocal(pwInput.value);
  scoreBadge.textContent = res.label;
  scoreBadge.className = `badge ${res.tone}`;
  entropyReadout.textContent = `${res.bits.toFixed(1)} bits`;
  findings.textContent = res.msg;
});

document.getElementById("toggle-eye").addEventListener("click", (e) => {
  const hidden = pwInput.type === "password";
  pwInput.type = hidden ? "text" : "password";
  e.target.textContent = hidden ? "Hide" : "Show";
});

document.getElementById("btn-key").addEventListener("click", () => {
  mode = "random";
  document.getElementById("btn-key").classList.add("active");
  document.getElementById("btn-phrase").classList.remove("active");
});

document.getElementById("btn-phrase").addEventListener("click", () => {
  mode = "passphrase";
  document.getElementById("btn-phrase").classList.add("active");
  document.getElementById("btn-key").classList.remove("active");
});

document.getElementById("btn-generate").addEventListener("click", () => {
  currentGenerated = mode === "passphrase" ? generatePassphrase(4) : generateKey(16);
  document.getElementById("gen-output").textContent = currentGenerated;
  document.getElementById("btn-copy").disabled = false;
  document.getElementById("copy-msg").textContent = "";
});

document.getElementById("btn-copy").addEventListener("click", async () => {
  if (!currentGenerated) return;
  await navigator.clipboard.writeText(currentGenerated);
  document.getElementById("copy-msg").textContent = "Copied to clipboard.";
});
