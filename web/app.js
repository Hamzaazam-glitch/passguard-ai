const passwordInput = document.getElementById("password-input");
const toggleVisibilityBtn = document.getElementById("toggle-visibility");
const scoreValue = document.getElementById("score-value");
const meterTrack = document.getElementById("meter-track");
const meterFill = document.getElementById("meter-fill");
const ruleBadge = document.getElementById("rule-badge");
const mlBadge = document.getElementById("ml-badge");
const entropyValue = document.getElementById("entropy-value");
const crackTimeValue = document.getElementById("crack-time-value");
const reasonsList = document.getElementById("reasons-list");

const lengthSlider = document.getElementById("length-slider");
const lengthValue = document.getElementById("length-value");
const generateBtn = document.getElementById("generate-btn");
const analyzeGeneratedBtn = document.getElementById("analyze-generated-btn");
const copyBtn = document.getElementById("copy-btn");
const generatedOutput = document.getElementById("generated-output");
const genEntropy = document.getElementById("gen-entropy");
const genCrack = document.getElementById("gen-crack");
const copyFeedback = document.getElementById("copy-feedback");

const healthDot = document.getElementById("health-dot");
const healthText = document.getElementById("health-text");

let debounceTimer = null;
let latestGenerated = "";

function setBadge(el, text, tone) {
  el.textContent = text;
  el.className = `badge badge-${tone}`;
}

function resetAnalyzer() {
  scoreValue.textContent = "— / 100";
  meterFill.style.width = "0%";
  meterFill.style.backgroundColor = "var(--text-muted)";
  meterTrack.setAttribute("aria-valuenow", "0");
  setBadge(ruleBadge, "Awaiting input", "neutral");
  setBadge(mlBadge, "Awaiting input", "neutral");
  entropyValue.textContent = "—";
  crackTimeValue.textContent = "—";
  reasonsList.innerHTML =
    '<li class="reason-empty">Type any password above to inspect dictionary hits, pattern checks, and ML probabilities.</li>';
}

function renderAnalysis(data) {
  const score = Number(data.score);
  scoreValue.textContent = `${score} / 100`;
  meterFill.style.width = `${score}%`;
  meterTrack.setAttribute("aria-valuenow", String(score));

  if (data.is_weak) {
    meterFill.style.backgroundColor = "var(--accent-crimson)";
    setBadge(ruleBadge, `Weak (${score}/100)`, "weak");
  } else if (score < 80) {
    meterFill.style.backgroundColor = "var(--accent-amber)";
    setBadge(ruleBadge, `Moderate (${score}/100)`, "moderate");
  } else {
    meterFill.style.backgroundColor = "var(--accent-emerald)";
    setBadge(ruleBadge, `Strong (${score}/100)`, "strong");
  }

  const mlPct = `${(Number(data.ml_confidence) * 100).toFixed(1)}%`;
  const mlTone = data.ml_verdict === "Strong" ? "strong" : "weak";
  setBadge(mlBadge, `${data.ml_verdict} (${mlPct})`, mlTone);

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
    li.textContent = "Passes NIST SP 800-63B length, complexity, dictionary, and pattern checks.";
    reasonsList.appendChild(li);
  }
}

async function analyzePassword(password) {
  if (!password) {
    resetAnalyzer();
    return;
  }
  const resp = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password }),
  });
  if (!resp.ok) {
    return;
  }
  const data = await resp.json();
  renderAnalysis(data);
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
  }, 90);
});

toggleVisibilityBtn.addEventListener("click", () => {
  const hidden = passwordInput.type === "password";
  passwordInput.type = hidden ? "text" : "password";
  toggleVisibilityBtn.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
  toggleVisibilityBtn.setAttribute("title", hidden ? "Hide password" : "Show password");
});

document.querySelectorAll(".sample-chip").forEach((btn) => {
  btn.addEventListener("click", () => {
    const sample = btn.getAttribute("data-sample") || "";
    passwordInput.value = sample;
    analyzePassword(sample);
  });
});

lengthSlider.addEventListener("input", () => {
  lengthValue.textContent = `${lengthSlider.value} chars`;
});

async function generatePassword() {
  const length = Number(lengthSlider.value);
  const resp = await fetch("/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ length, count: 1 }),
  });
  if (!resp.ok) {
    return;
  }
  const payload = await resp.json();
  const item = payload.passwords[0];
  latestGenerated = item.password;
  generatedOutput.textContent = item.password;
  generatedOutput.classList.add("active");
  genEntropy.textContent = `${Number(item.entropy_bits).toFixed(2)} bits`;
  genCrack.textContent = item.crack_time;
  copyBtn.disabled = false;
  analyzeGeneratedBtn.disabled = false;
  copyFeedback.textContent = "";
}

generateBtn.addEventListener("click", generatePassword);

analyzeGeneratedBtn.addEventListener("click", () => {
  if (!latestGenerated) return;
  passwordInput.value = latestGenerated;
  analyzePassword(latestGenerated);
});

copyBtn.addEventListener("click", async () => {
  if (!latestGenerated) return;
  try {
    await navigator.clipboard.writeText(latestGenerated);
    copyFeedback.textContent = "Copied generated password to clipboard.";
  } catch {
    copyFeedback.textContent = "Clipboard unavailable; select and copy manually.";
  }
});

async function loadHealth() {
  try {
    const resp = await fetch("/api/health");
    if (!resp.ok) throw new Error("Health check failed");
    const data = await resp.json();
    healthDot.classList.toggle("online", Boolean(data.model_loaded));
    healthText.textContent = data.model_loaded
      ? `Engine Online · ${data.dataset_size.toLocaleString()} SecLists entries`
      : "Engine Degraded";
  } catch {
    healthText.textContent = "Engine Offline";
  }
}

async function loadBenchmark() {
  try {
    const resp = await fetch("/api/benchmark");
    if (!resp.ok) return;
    const { metrics } = await resp.json();
    document.getElementById("bench-len-before").textContent = metrics.avg_length.before.toFixed(2);
    document.getElementById("bench-len-after").textContent = metrics.avg_length.after.toFixed(2);
    document.getElementById("bench-ent-before").textContent = `${metrics.avg_shannon_entropy_bits.before.toFixed(2)} bits`;
    document.getElementById("bench-ent-after").textContent = `${metrics.avg_shannon_entropy_bits.after.toFixed(2)} bits`;
    document.getElementById("bench-weak-before").textContent = metrics.rule_flagged_weak_count.before.toLocaleString();
    document.getElementById("bench-weak-after").textContent = metrics.rule_flagged_weak_count.after.toLocaleString();
    document.getElementById("bench-ml-acc").textContent = `${(metrics.ml_test_accuracy.after * 100).toFixed(1)}%`;
  } catch {
    // Keep placeholders if benchmark file is unavailable
  }
}

loadHealth();
loadBenchmark();
