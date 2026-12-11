const RING_CIRCUMFERENCE = 2 * Math.PI * 50;
const SCRAMBLE_GLYPHS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*";

const passwordInput = document.getElementById("password-input");
const toggleVisibilityBtn = document.getElementById("toggle-visibility");
const scoreValue = document.getElementById("score-value");
const ringProgress = document.getElementById("ring-progress");
const ruleBadge = document.getElementById("rule-badge");
const mlBadge = document.getElementById("ml-badge");
const mlConfFill = document.getElementById("ml-conf-fill");
const hibpBadge = document.getElementById("hibp-badge");
const entropyValue = document.getElementById("entropy-value");
const crackTimeValue = document.getElementById("crack-time-value");
const reasonsList = document.getElementById("reasons-list");
const rtVulnBadge = document.getElementById("rt-vuln-badge");
const rtVector = document.getElementById("rt-vector");
const rtGpuFast = document.getElementById("rt-gpu-fast");
const rtGpuSalted = document.getElementById("rt-gpu-salted");
const rtGpuKdf = document.getElementById("rt-gpu-kdf");
const rtBlueFix = document.getElementById("rt-blue-fix");

const modeRandomBtn = document.getElementById("mode-random-btn");
const modePassphraseBtn = document.getElementById("mode-passphrase-btn");
const sliderLabel = document.getElementById("slider-label");
const lengthSlider = document.getElementById("length-slider");
const lengthValue = document.getElementById("length-value");
const sliderMin = document.getElementById("slider-min");
const sliderMid = document.getElementById("slider-mid");
const sliderMax = document.getElementById("slider-max");
const vaultModeNote = document.getElementById("vault-mode-note");
const generateBtn = document.getElementById("generate-btn");
const analyzeGeneratedBtn = document.getElementById("analyze-generated-btn");
const copyBtn = document.getElementById("copy-btn");
const generatedOutput = document.getElementById("generated-output");
const genEntropy = document.getElementById("gen-entropy");
const genCrack = document.getElementById("gen-crack");

const healthDot = document.getElementById("health-dot");
const healthText = document.getElementById("health-text");
const toastEl = document.getElementById("toast");

let debounceTimer = null;
let toastTimer = null;
let latestGenerated = "";
let generatorMode = "random";

function showToast(message) {
  toastEl.textContent = message;
  toastEl.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.classList.remove("show");
  }, 2400);
}

function setBadge(el, text, tone) {
  el.textContent = text;
  el.className = `badge badge-${tone}`;
}

function resetAnalyzer() {
  scoreValue.textContent = "—";
  ringProgress.style.strokeDashoffset = String(RING_CIRCUMFERENCE);
  ringProgress.style.stroke = "var(--text-muted)";
  setBadge(ruleBadge, "Awaiting input", "neutral");
  setBadge(mlBadge, "Awaiting input", "neutral");
  setBadge(hibpBadge, "Awaiting input", "neutral");
  mlConfFill.style.transform = "scaleX(0)";
  mlConfFill.style.backgroundColor = "var(--text-muted)";
  entropyValue.textContent = "—";
  crackTimeValue.textContent = "—";
  reasonsList.innerHTML =
    '<li class="reason-empty">Enter any password or select a sample chip to inspect dictionary hits, leetspeak, keyboard walks, HIBP breaches, and ML confidence.</li>';
  setBadge(rtVulnBadge, "Awaiting target", "neutral");
  rtVector.textContent = "Enter or test a password in the Analyzer above";
  rtGpuFast.textContent = "—";
  rtGpuSalted.textContent = "—";
  rtGpuKdf.textContent = "—";
  rtBlueFix.textContent = "Blue Team Fix: Use 16+ char CSPRNG keys or 4-word passphrases backed by Argon2id.";
}

function renderAnalysis(data) {
  const score = Number(data.score);
  scoreValue.textContent = String(score);
  const offset = RING_CIRCUMFERENCE * (1 - score / 100);
  ringProgress.style.strokeDashoffset = String(offset);

  if (data.is_weak) {
    ringProgress.style.stroke = "var(--accent-crimson)";
    setBadge(ruleBadge, `Weak (${score}/100)`, "weak");
  } else if (score < 80) {
    ringProgress.style.stroke = "var(--accent-amber)";
    setBadge(ruleBadge, `Moderate (${score}/100)`, "moderate");
  } else {
    ringProgress.style.stroke = "var(--accent-emerald)";
    setBadge(ruleBadge, `Strong (${score}/100)`, "strong");
  }

  const conf = Number(data.ml_confidence);
  const mlPct = `${(conf * 100).toFixed(1)}%`;
  const mlTone = data.ml_verdict === "Strong" ? "strong" : "weak";
  setBadge(mlBadge, `${data.ml_verdict} (${mlPct})`, mlTone);
  mlConfFill.style.transform = `scaleX(${Math.max(0, Math.min(1, conf))})`;
  mlConfFill.style.backgroundColor =
    data.ml_verdict === "Strong" ? "var(--accent-emerald)" : "var(--accent-crimson)";

  if (data.breach && data.breach.checked) {
    if (data.breach.breached) {
      setBadge(
        hibpBadge,
        `Found in ${Number(data.breach.breach_count).toLocaleString()} real data breaches`,
        "weak"
      );
    } else {
      setBadge(hibpBadge, "0 Known Breaches (k-Anonymity Verified)", "strong");
    }
  } else {
    setBadge(hibpBadge, "HIBP Offline (Local Checks Only)", "neutral");
  }

  entropyValue.textContent = `${Number(data.entropy_bits).toFixed(2)} bits`;
  crackTimeValue.textContent = data.crack_time;

  reasonsList.innerHTML = "";
  if (data.reasons && data.reasons.length > 0) {
    for (const reason of data.reasons) {
      const li = document.createElement("li");
      li.className = "reason-warn";
      li.textContent = reason;
      reasonsList.appendChild(li);
    }
  } else {
    const li = document.createElement("li");
    li.className = "reason-pass";
    li.textContent = "Passes NIST SP 800-63B length, complexity, dictionary, leetspeak, and pattern checks.";
    reasonsList.appendChild(li);
  }
}

async function analyzePassword(password) {
  if (!password) {
    resetAnalyzer();
    return;
  }
  const [analyzeResp, rtResp] = await Promise.all([
    fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password, check_breach: true }),
    }),
    fetch("/api/redteam", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    }),
  ]);
  if (analyzeResp.ok) {
    renderAnalysis(await analyzeResp.json());
  }
  if (rtResp.ok) {
    renderRedTeam(await rtResp.json());
  }
}

function renderRedTeam(rt) {
  const vuln = rt.vulnerability_level;
  const tone =
    vuln === "Critical" || vuln === "High" ? "weak" : vuln === "Moderate" ? "moderate" : "strong";
  setBadge(rtVulnBadge, vuln, tone);
  rtVector.textContent = rt.attack_vector;
  rtGpuFast.textContent = rt.gpu_estimates.fast_unsalted_md5_sha1.time;
  rtGpuSalted.textContent = rt.gpu_estimates.standard_salted_sha256.time;
  rtGpuKdf.textContent = rt.gpu_estimates.slow_kdf_bcrypt_argon2.time;
  rtBlueFix.textContent = `Blue Team Fix: ${rt.blue_team_fix}`;
}

passwordInput.addEventListener("input", () => {
  clearTimeout(debounceTimer);
  const val = passwordInput.value;
  if (!val) {
    resetAnalyzer();
    return;
  }
  debounceTimer = setTimeout(() => {
    analyzePassword(val);
  }, 140);
});

toggleVisibilityBtn.addEventListener("click", () => {
  const hidden = passwordInput.type === "password";
  passwordInput.type = hidden ? "text" : "password";
  toggleVisibilityBtn.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
  toggleVisibilityBtn.setAttribute("title", hidden ? "Hide password" : "Show password");
});

document.querySelectorAll(".sample-chip[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const sample = btn.getAttribute("data-sample") || "";
    passwordInput.value = sample;
    analyzePassword(sample);
  });
});

document.getElementById("chip-rt-mutation").addEventListener("click", (e) => {
  const sample = e.currentTarget.getAttribute("data-rt") || "Password2025!";
  passwordInput.value = sample;
  analyzePassword(sample);
});

function setGeneratorMode(mode) {
  generatorMode = mode;
  modeRandomBtn.classList.toggle("active", mode === "random");
  modePassphraseBtn.classList.toggle("active", mode === "passphrase");
  if (mode === "passphrase") {
    sliderLabel.textContent = "Word Count";
    lengthSlider.min = "3";
    lengthSlider.max = "6";
    lengthSlider.value = "4";
    lengthValue.textContent = "4 words + 2 digits";
    sliderMin.textContent = "3";
    sliderMid.textContent = "4";
    sliderMax.textContent = "6";
    vaultModeNote.innerHTML =
      "NIST-aligned memorable words drawn via <code>secrets.choice()</code> with a random 2-digit suffix.";
  } else {
    sliderLabel.textContent = "Key Length";
    lengthSlider.min = "12";
    lengthSlider.max = "32";
    lengthSlider.value = "16";
    lengthValue.textContent = "16 chars";
    sliderMin.textContent = "12";
    sliderMid.textContent = "22";
    sliderMax.textContent = "32";
    vaultModeNote.innerHTML =
      "Guaranteed uppercase, lowercase, digit, and symbol shuffled via <code>secrets.SystemRandom()</code>.";
  }
}

modeRandomBtn.addEventListener("click", () => setGeneratorMode("random"));
modePassphraseBtn.addEventListener("click", () => setGeneratorMode("passphrase"));

lengthSlider.addEventListener("input", () => {
  lengthValue.textContent =
    generatorMode === "passphrase" ? `${lengthSlider.value} words + 2 digits` : `${lengthSlider.value} chars`;
});

function scrambleReveal(finalText, onDone) {
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reducedMotion) {
    generatedOutput.textContent = finalText;
    onDone();
    return;
  }
  let frame = 0;
  const totalFrames = 10;
  const timer = setInterval(() => {
    frame += 1;
    const lockedCount = Math.floor((frame / totalFrames) * finalText.length);
    let preview = "";
    for (let i = 0; i < finalText.length; i += 1) {
      if (i < lockedCount) {
        preview += finalText[i];
      } else {
        preview += SCRAMBLE_GLYPHS[(frame * 7 + i * 13) % SCRAMBLE_GLYPHS.length];
      }
    }
    generatedOutput.textContent = preview;
    if (frame >= totalFrames) {
      clearInterval(timer);
      generatedOutput.textContent = finalText;
      onDone();
    }
  }, 24);
}

async function generatePassword(autoAnalyze = false) {
  const sliderVal = Number(lengthSlider.value);
  const body =
    generatorMode === "passphrase"
      ? { mode: "passphrase", word_count: sliderVal, count: 1 }
      : { mode: "random", length: sliderVal, count: 1 };

  const resp = await fetch("/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) return;
  const payload = await resp.json();
  const item = payload.passwords[0];
  latestGenerated = item.password;
  generatedOutput.classList.add("active");
  genEntropy.textContent = `${Number(item.entropy_bits).toFixed(2)} bits`;
  genCrack.textContent = item.crack_time;
  copyBtn.disabled = false;
  analyzeGeneratedBtn.disabled = false;

  scrambleReveal(item.password, () => {
    if (autoAnalyze) {
      passwordInput.value = item.password;
      analyzePassword(item.password);
    }
  });
}

generateBtn.addEventListener("click", () => generatePassword(false));
document.getElementById("chip-gen-test").addEventListener("click", () => generatePassword(true));

analyzeGeneratedBtn.addEventListener("click", () => {
  if (!latestGenerated) return;
  passwordInput.value = latestGenerated;
  analyzePassword(latestGenerated);
});

copyBtn.addEventListener("click", async () => {
  if (!latestGenerated) return;
  try {
    await navigator.clipboard.writeText(latestGenerated);
    showToast("Copied generated CSPRNG credential to clipboard.");
  } catch {
    showToast("Clipboard blocked; select and copy the key manually.");
  }
});

/* Zero-Knowledge Client-Side CSV Vault Auditor */
const LOCAL_WEAK_STEMS = new Set([
  "password", "admin", "letmein", "qwerty", "welcome", "iloveyou", "monkey",
  "dragon", "football", "baseball", "123456", "12345678", "123456789", "abc123",
  "passw0rd", "asdfgh", "zxcvbn",
]);
const LOCAL_WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx"];

function normalizeLeetClient(pw) {
  return pw
    .toLowerCase()
    .replace(/@/g, "a")
    .replace(/0/g, "o")
    .replace(/[1!]/g, "i")
    .replace(/3/g, "e")
    .replace(/\$/g, "s");
}

function calcShannonClient(pw) {
  if (!pw) return 0;
  const counts = new Map();
  for (const ch of pw) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const count of counts.values()) {
    const p = count / pw.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * pw.length * 100) / 100;
}

function maskSecret(pw) {
  if (pw.length <= 2) return "*".repeat(pw.length);
  return `${pw[0]}${"*".repeat(Math.min(10, pw.length - 2))}${pw[pw.length - 1]}`;
}

function parseCsvRows(csvText) {
  const rows = [];
  for (const rawLine of csvText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const commaIdx = line.indexOf(",");
    if (commaIdx === -1) continue;
    const site = line.slice(0, commaIdx).trim().replace(/^"|"$/g, "");
    const password = line.slice(commaIdx + 1).trim().replace(/^"|"$/g, "");
    if (site.toLowerCase() === "site" && password.toLowerCase() === "password") continue;
    if (site && password) rows.push({ site, password });
  }
  return rows;
}

function auditVaultLocally(csvText) {
  const entries = parseCsvRows(csvText);
  if (entries.length === 0) {
    showToast("No valid site,password rows found in CSV.");
    return;
  }
  const usageCounts = new Map();
  for (const entry of entries) {
    usageCounts.set(entry.password, (usageCounts.get(entry.password) || 0) + 1);
  }

  let weakCount = 0;
  let reusedCount = 0;
  let entropySum = 0;
  const tbody = document.getElementById("vault-table-body");
  tbody.innerHTML = "";

  for (const entry of entries) {
    const pw = entry.password;
    const entropy = calcShannonClient(pw);
    entropySum += entropy;
    const findings = [];
    const lower = pw.toLowerCase();
    const leetStem = normalizeLeetClient(lower.replace(/[0-9!@#$%^&*]+$/g, ""));

    if (pw.length < 8) findings.push("Below 8 chars");
    if (LOCAL_WEAK_STEMS.has(lower) || LOCAL_WEAK_STEMS.has(normalizeLeetClient(lower)) || LOCAL_WEAK_STEMS.has(leetStem)) {
      findings.push("Common/leetspeak match");
    }
    if (LOCAL_WALKS.some((w) => lower.includes(w))) {
      findings.push("Keyboard walk");
    }
    if (entropy < 40) findings.push("Low entropy");

    const reuseHits = usageCounts.get(pw) || 1;
    const isReused = reuseHits > 1;
    if (isReused) {
      reusedCount += 1;
      findings.push(`Reused across ${reuseHits} sites`);
    }

    const isWeak = findings.length > 0 && !(findings.length === 1 && isReused && entropy >= 45);
    if (isWeak) weakCount += 1;

    const tr = document.createElement("tr");
    const verdictTone = isWeak ? "weak" : isReused ? "moderate" : "strong";
    const verdictLabel = isWeak ? "Weak" : isReused ? "Reused" : "Strong";
    const reuseLabel = isReused ? `Reused (${reuseHits}x)` : "Unique";

    tr.innerHTML = `
      <td>${escapeHtml(entry.site)}</td>
      <td class="mono">${escapeHtml(maskSecret(pw))}</td>
      <td class="mono">${entropy.toFixed(1)} bits</td>
      <td><span class="badge badge-${isReused ? "moderate" : "neutral"}">${reuseLabel}</span></td>
      <td><span class="badge badge-${verdictTone}">${verdictLabel}</span></td>
      <td>${findings.length ? escapeHtml(findings.join(", ")) : "Passes local checks"}</td>
    `;
    tbody.appendChild(tr);
  }

  document.getElementById("vault-total").textContent = String(entries.length);
  document.getElementById("vault-weak").textContent = String(weakCount);
  document.getElementById("vault-reused").textContent = String(reusedCount);
  document.getElementById("vault-entropy").textContent = `${(entropySum / entries.length).toFixed(1)} bits`;
  document.getElementById("vault-summary").hidden = false;
  document.getElementById("vault-table-wrap").hidden = false;
}

function escapeHtml(text) {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const dropZone = document.getElementById("csv-drop-zone");
const csvFileInput = document.getElementById("csv-file-input");

dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  dropZone.classList.add("drag-over");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("drag-over");
});

dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("drag-over");
  const file = event.dataTransfer && event.dataTransfer.files[0];
  if (!file) return;
  file.text().then((txt) => auditVaultLocally(txt));
});

csvFileInput.addEventListener("change", () => {
  const file = csvFileInput.files && csvFileInput.files[0];
  if (!file) return;
  file.text().then((txt) => auditVaultLocally(txt));
});

document.getElementById("load-sample-vault-btn").addEventListener("click", () => {
  const sampleCsv = [
    "site,password",
    "university-portal,P@ssw0rd",
    "github-dev,P@ssw0rd",
    "legacy-forum,123456",
    "cloud-sandbox,qwerty123",
    "vault-primary,K9#mP2!xQ7@vL4$n",
    "backup-node,tiger-amber-prism-cedar-47",
  ].join("\n");
  auditVaultLocally(sampleCsv);
  showToast("Audited 6 sample vault entries 100% locally in browser.");
});

document.getElementById("cta-studio").addEventListener("click", () => {
  document.getElementById("studio").scrollIntoView({ behavior: "smooth" });
  setTimeout(() => passwordInput.focus(), 320);
});

document.getElementById("cta-audit").addEventListener("click", async () => {
  document.getElementById("benchmark").scrollIntoView({ behavior: "smooth" });
  await loadBenchmark();
  showToast("1,000-password SecLists benchmark refreshed.");
});

async function loadHealth() {
  try {
    const resp = await fetch("/api/health");
    if (!resp.ok) throw new Error("Health failed");
    const data = await resp.json();
    healthDot.classList.toggle("online", Boolean(data.model_loaded));
    healthText.textContent = data.model_loaded
      ? `API Online (${data.dataset_size.toLocaleString()} keys)`
      : "API Degraded";
  } catch {
    healthText.textContent = "API Offline";
  }
}

async function loadBenchmark() {
  try {
    const resp = await fetch("/api/benchmark");
    if (!resp.ok) return;
    const { metrics } = await resp.json();

    const lenBefore = metrics.avg_length.before;
    const lenAfter = metrics.avg_length.after;
    const entBefore = metrics.avg_shannon_entropy_bits.before;
    const entAfter = metrics.avg_shannon_entropy_bits.after;
    const weakBefore = metrics.rule_flagged_weak_count.before;
    const weakAfter = metrics.rule_flagged_weak_count.after;
    const mlAcc = metrics.ml_test_accuracy.after;

    document.getElementById("bench-len-before").textContent = lenBefore.toFixed(2);
    document.getElementById("bench-len-after").textContent = lenAfter.toFixed(2);
    document.getElementById("bench-ent-before").textContent = `${entBefore.toFixed(2)} bits`;
    document.getElementById("bench-ent-after").textContent = `${entAfter.toFixed(2)} bits`;
    document.getElementById("bench-weak-before").textContent = weakBefore.toLocaleString();
    document.getElementById("bench-weak-after").textContent = weakAfter.toLocaleString();
    document.getElementById("bench-ml-acc").textContent = `${(mlAcc * 100).toFixed(1)}%`;
    document.getElementById("hero-acc").textContent = `${(mlAcc * 100).toFixed(1)}%`;

    document.getElementById("bar-len-before").style.transform = `scaleX(${Math.min(1, lenBefore / 20)})`;
    document.getElementById("bar-len-after").style.transform = `scaleX(${Math.min(1, lenAfter / 20)})`;
    document.getElementById("bar-ent-before").style.transform = `scaleX(${Math.min(1, entBefore / 70)})`;
    document.getElementById("bar-ent-after").style.transform = `scaleX(${Math.min(1, entAfter / 70)})`;
    document.getElementById("bar-weak-before").style.transform = `scaleX(${Math.min(1, weakBefore / 1000)})`;
    document.getElementById("bar-weak-after").style.transform = `scaleX(${Math.min(1, weakAfter / 1000)})`;
    document.getElementById("bar-ml-acc").style.transform = `scaleX(${Math.min(1, mlAcc)})`;
  } catch {
    // Keep placeholders if CSV is unavailable
  }
}

function initScrollReveals() {
  const nodes = document.querySelectorAll(".reveal");
  if (!("IntersectionObserver" in window)) {
    nodes.forEach((n) => n.classList.add("is-visible"));
    return;
  }
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.08 }
  );
  nodes.forEach((n) => observer.observe(n));
}

function initVaultGrid() {
  const canvas = document.getElementById("vault-grid");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  let width = 0;
  let height = 0;
  const dots = Array.from({ length: 28 }, (_, i) => ({
    x: ((i * 97) % 100) / 100,
    y: ((i * 53) % 100) / 100,
    vx: ((i % 5) - 2) * 0.00018,
    vy: (((i + 2) % 5) - 2) * 0.00014,
  }));

  function resize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);
    ctx.strokeStyle = "rgba(255, 255, 255, 0.03)";
    ctx.lineWidth = 1;
    const step = 64;
    for (let x = 0; x < width; x += step) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, height);
      ctx.stroke();
    }
    for (let y = 0; y < height; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    }

    ctx.fillStyle = "rgba(16, 185, 129, 0.28)";
    for (const d of dots) {
      if (!reduced) {
        d.x = (d.x + d.vx + 1) % 1;
        d.y = (d.y + d.vy + 1) % 1;
      }
      ctx.beginPath();
      ctx.arc(d.x * width, d.y * height, 1.5, 0, Math.PI * 2);
      ctx.fill();
    }
    if (!reduced) requestAnimationFrame(draw);
  }

  resize();
  window.addEventListener("resize", resize);
  draw();
}

initScrollReveals();
initVaultGrid();
loadHealth();
loadBenchmark();
