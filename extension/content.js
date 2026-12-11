(() => {
  const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const LOWER = "abcdefghijklmnopqrstuvwxyz";
  const DIGITS = "0123456789";
  const SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";
  const ALL = UPPER + LOWER + DIGITS + SYMBOLS;
  const WALKS = ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx"];
  const WEAK = new Set([
    "password", "admin", "letmein", "qwerty", "welcome", "iloveyou",
    "123456", "12345678", "123456789", "abc123", "passw0rd", "asdfgh", "zxcvbn",
  ]);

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

  function generateStrong(length = 16) {
    const chars = [
      UPPER[cryptoIndex(UPPER.length)],
      LOWER[cryptoIndex(LOWER.length)],
      DIGITS[cryptoIndex(DIGITS.length)],
      SYMBOLS[cryptoIndex(SYMBOLS.length)],
    ];
    for (let i = 4; i < length; i += 1) {
      chars.push(ALL[cryptoIndex(ALL.length)]);
    }
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = cryptoIndex(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  function normalizeLeet(pw) {
    return pw
      .toLowerCase()
      .replace(/@/g, "a")
      .replace(/0/g, "o")
      .replace(/[1!]/g, "i")
      .replace(/3/g, "e")
      .replace(/\$/g, "s");
  }

  function shannonBits(pw) {
    if (!pw) return 0;
    const counts = new Map();
    for (const ch of pw) counts.set(ch, (counts.get(ch) || 0) + 1);
    let h = 0;
    for (const c of counts.values()) {
      const p = c / pw.length;
      h -= p * Math.log2(p);
    }
    return Math.round(h * pw.length * 10) / 10;
  }

  function evaluateLocal(pw) {
    if (!pw) return { score: 0, label: "Ready", color: "#9aa7bd", bits: 0 };
    let score = 100;
    const lower = pw.toLowerCase();
    const stem = normalizeLeet(lower.replace(/[0-9!@#$%^&*]+$/g, ""));
    if (WEAK.has(lower) || WEAK.has(normalizeLeet(lower)) || WEAK.has(stem)) score -= 50;
    if (pw.length < 8) score -= 35;
    else if (pw.length < 12) score -= 15;
    if (!/[A-Z]/.test(pw)) score -= 10;
    if (!/[a-z]/.test(pw)) score -= 10;
    if (!/[0-9]/.test(pw)) score -= 10;
    if (!/[^A-Za-z0-9\s]/.test(pw)) score -= 10;
    if (WALKS.some((w) => lower.includes(w))) score -= 15;
    const bits = shannonBits(pw);
    if (bits < 40) score -= 15;
    score = Math.max(0, Math.min(100, score));
    const color = score < 60 ? "#ef4444" : score < 80 ? "#f59e0b" : "#10b981";
    const label = score < 60 ? "Weak" : score < 80 ? "Moderate" : "Strong";
    return { score, label, color, bits };
  }

  const host = document.createElement("div");
  host.style.cssText = "position:fixed;z-index:2147483647;display:none;";
  const shadow = host.attachShadow({ mode: "closed" });
  shadow.innerHTML = `
    <style>
      .pill {
        display:flex;align-items:center;gap:8px;padding:6px 10px;border-radius:10px;
        background:#0b0f19;border:1px solid rgba(255,255,255,0.16);color:#f8fafc;
        font:600 12px/1.2 "Segoe UI",system-ui,sans-serif;box-shadow:0 10px 26px rgba(0,0,0,0.48);
      }
      .dot { width:8px;height:8px;border-radius:50%;background:#9aa7bd;flex-shrink:0; }
      .meta { font-family:ui-monospace,Consolas,monospace;color:#cbd5e1; }
      button {
        border:1px solid rgba(16,185,129,0.45);background:rgba(16,185,129,0.16);color:#6ee7b7;
        font:600 11px/1 "Segoe UI",system-ui,sans-serif;padding:5px 8px;border-radius:7px;cursor:pointer;
      }
      button:hover { background:rgba(16,185,129,0.28); }
    </style>
    <div class="pill">
      <span class="dot" id="pg-dot"></span>
      <span id="pg-status">PassGuard Ready</span>
      <span class="meta" id="pg-meta"></span>
      <button type="button" id="pg-gen">Generate Strong</button>
    </div>
  `;

  let activeInput = null;
  let attached = false;

  function ensureMounted() {
    if (!attached && document.body) {
      document.body.appendChild(host);
      attached = true;
    }
  }

  function updatePill(input) {
    ensureMounted();
    const rect = input.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) {
      host.style.display = "none";
      return;
    }
    const res = evaluateLocal(input.value);
    shadow.getElementById("pg-dot").style.background = res.color;
    shadow.getElementById("pg-status").textContent = input.value ? `${res.label} (${res.score}/100)` : "PassGuard";
    shadow.getElementById("pg-meta").textContent = input.value ? `${res.bits}b` : "";
    host.style.left = `${Math.max(8, Math.min(window.innerWidth - 300, rect.left))}px`;
    host.style.top = `${Math.min(window.innerHeight - 44, rect.bottom + 6)}px`;
    host.style.display = "block";
  }

  shadow.getElementById("pg-gen").addEventListener("mousedown", (e) => {
    e.preventDefault();
    if (!activeInput) return;
    const key = generateStrong(16);
    activeInput.value = key;
    activeInput.dispatchEvent(new Event("input", { bubbles: true }));
    activeInput.dispatchEvent(new Event("change", { bubbles: true }));
    updatePill(activeInput);
  });

  document.addEventListener("focusin", (e) => {
    const target = e.target;
    if (target && target.tagName === "INPUT" && target.type === "password") {
      activeInput = target;
      updatePill(target);
    }
  });

  document.addEventListener("input", (e) => {
    if (activeInput && e.target === activeInput) {
      updatePill(activeInput);
    }
  });

  document.addEventListener("focusout", (e) => {
    if (e.target === activeInput) {
      setTimeout(() => {
        if (document.activeElement !== activeInput) {
          host.style.display = "none";
        }
      }, 150);
    }
  });
})();
