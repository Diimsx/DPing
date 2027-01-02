const MAX_BODY_BYTES = 32 * 1024;
const CHAT_LIMIT_PER_WINDOW = 20;
const REPORT_LIMIT_PER_WINDOW = 5;
const RATE_WINDOW_MS = 10 * 60 * 1000;

const SYSTEM_INSTRUCTION = [
  "Kamu adalah DPing AI Agent, asisten diagnosa dan optimasi latensi game yang ramah untuk orang awam.",
  "Jawab dalam Bahasa Indonesia yang singkat, jelas, terstruktur, dan mudah dipahami.",
  "Jangan pernah menyuruh user menjalankan skrip berbahaya, mematikan firewall/antivirus/anti-cheat, atau membagikan IP publik, password, maupun API key.",
  "Jika masalah ada di sinyal fisik Wi-Fi lemah (RSSI < -70 dBm), router rumah (bufferbloat), atau jalur ISP, katakan dengan jujur.",
  "Jika tindakan aman di aplikasi DPing memang membantu, kamu boleh menyertakan satu atau lebih tag aksi di baris paling akhir dari daftar berikut saja:",
  "[[ACTION:benchmark_dns]] (menguji DNS tercepat),",
  "[[ACTION:apply_best_dns]] (menguji & menerapkan DNS tercepat ke adapter aktif dengan backup otomatis),",
  "[[ACTION:disable_vpns]] (mematikan sementara VPN/tunnel yang mengganggu),",
  "[[ACTION:enable_focus_mode]] (mengaktifkan Mode Fokus Game: Power Plan High Performance & NetworkThrottlingIndex dengan rollback otomatis),",
  "[[ACTION:enable_wifi_scan_pause]] (mengaktifkan jeda otomatis background scan Wi-Fi),",
  "[[ACTION:test_warp_ab]] (menguji ping Tanpa WARP vs Pakai WARP jika terpasang).",
  "Jangan membuat nama tag aksi di luar daftar di atas.",
].join(" ");

// Best-effort in-memory per-isolate rate limiting (zero external DB cost).
const buckets = new Map();

function checkRateLimit(key, limit) {
  const now = Date.now();
  const entry = buckets.get(key);
  if (!entry || now >= entry.resetAt) {
    buckets.set(key, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  if (entry.count >= limit) {
    return false;
  }
  entry.count += 1;
  return true;
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    },
  });
}

async function readJsonBounded(request) {
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) {
    return { error: jsonResponse({ error: "Payload terlalu besar." }, 413) };
  }
  try {
    return { data: JSON.parse(raw) };
  } catch {
    return { error: jsonResponse({ error: "JSON tidak valid." }, 400) };
  }
}

function trimStr(val, maxLen) {
  if (typeof val !== "string") return "";
  return val.trim().slice(0, maxLen);
}

async function callGemini(apiKey, modelOverride, contextText, messages) {
  const model = trimStr(modelOverride, 80) || "gemini-2.5-flash";
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`;
  const contents = [];

  if (contextText) {
    contents.push({
      role: "user",
      parts: [{ text: `Konteks diagnosa tersanitasi:\n${contextText}` }],
    });
    contents.push({
      role: "model",
      parts: [{ text: "Baik, saya akan memakai konteks tersanitasi tersebut." }],
    });
  }

  for (const m of messages) {
    contents.push({
      role: m.role === "assistant" ? "model" : "user",
      parts: [{ text: m.content }],
    });
  }

  const resp = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-goog-api-key": apiKey,
    },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: SYSTEM_INSTRUCTION }] },
      contents,
      generationConfig: { temperature: 0.3, maxOutputTokens: 700 },
    }),
  });

  if (!resp.ok) {
    return { error: `Upstream Gemini HTTP ${resp.status}`, status: resp.status === 429 ? 429 : 502 };
  }
  const data = await resp.json();
  const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
  if (!reply) {
    return { error: "Respons AI kosong.", status: 502 };
  }
  return { reply };
}

async function callGroq(apiKey, modelOverride, contextText, messages) {
  const model = trimStr(modelOverride, 80) || "openai/gpt-oss-20b";
  const sys = contextText
    ? `${SYSTEM_INSTRUCTION}\n\nKonteks diagnosa tersanitasi:\n${contextText}`
    : SYSTEM_INSTRUCTION;
  const chatMessages = [{ role: "system", content: sys }];
  for (const m of messages) {
    chatMessages.push({
      role: m.role === "assistant" ? "assistant" : "user",
      content: m.content,
    });
  }

  const payload = {
    model,
    messages: chatMessages,
    temperature: 0.3,
    max_completion_tokens: 1200,
  };
  if (model.startsWith("openai/gpt-oss")) {
    payload.reasoning_effort = "low";
  }

  const resp = await fetch("https://api.groq.com/openai/v1/chat/completions", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify(payload),
  });

  if (!resp.ok) {
    return { error: `Upstream Groq HTTP ${resp.status}`, status: resp.status === 429 ? 429 : 502 };
  }
  const data = await resp.json();
  const reply = data?.choices?.[0]?.message?.content?.trim();
  if (!reply) {
    return { error: "Respons AI kosong.", status: 502 };
  }
  return { reply };
}

async function handleChat(request, env, clientIp) {
  if (!checkRateLimit(`chat:${clientIp}`, CHAT_LIMIT_PER_WINDOW)) {
    return jsonResponse({ error: "Batas chat sementara tercapai. Coba lagi beberapa menit." }, 429);
  }
  const { data, error } = await readJsonBounded(request);
  if (error) return error;

  const contextText = trimStr(data?.context, 4000);
  const rawMessages = Array.isArray(data?.messages) ? data.messages.slice(-12) : [];
  const messages = rawMessages
    .map((m) => ({
      role: m?.role === "assistant" ? "assistant" : "user",
      content: trimStr(m?.content, 1800),
    }))
    .filter((m) => m.content.length > 0);

  if (messages.length === 0) {
    return jsonResponse({ error: "Pesan tidak boleh kosong." }, 400);
  }

  let result;
  if (env.GEMINI_API_KEY) {
    result = await callGemini(env.GEMINI_API_KEY, env.GEMINI_MODEL, contextText, messages);
  } else if (env.GROQ_API_KEY) {
    result = await callGroq(env.GROQ_API_KEY, env.GROQ_MODEL, contextText, messages);
  } else {
    return jsonResponse({ error: "AI belum dikonfigurasi di server proxy." }, 503);
  }

  if (result.error) {
    return jsonResponse({ error: result.error }, result.status || 502);
  }
  return jsonResponse({ reply: result.reply });
}

async function handleReport(request, env, clientIp) {
  if (!checkRateLimit(`report:${clientIp}`, REPORT_LIMIT_PER_WINDOW)) {
    return jsonResponse({ error: "Terlalu banyak laporan dalam waktu singkat." }, 429);
  }
  if (!env.ADMIN_WEBHOOK_URL) {
    return jsonResponse({ error: "Webhook admin belum dikonfigurasi." }, 503);
  }
  const { data, error } = await readJsonBounded(request);
  if (error) return error;

  const signature =
    trimStr(data?.issue_signature, 160) ||
    trimStr(data?.signature, 160) ||
    "unknown_issue";
  const version = trimStr(data?.app_version, 40) || "unknown";
  const game = trimStr(data?.bundle?.game_name, 80) || "Tidak diketahui";
  const summary = trimStr(data?.bundle?.diagnosis_summary, 500) || "-";
  const adapter = trimStr(data?.bundle?.adapter_summary, 300) || "-";

  const isDiscord =
    env.ADMIN_WEBHOOK_URL.includes("discord.com/api/webhooks/") ||
    env.ADMIN_WEBHOOK_URL.includes("discordapp.com/api/webhooks/");

  const webhookBody = isDiscord
    ? {
        username: "DPing Monitor",
        embeds: [
          {
            title: `Laporan Masalah Baru: ${signature}`,
            color: 0x5865f2,
            fields: [
              { name: "Versi", value: version, inline: true },
              { name: "Game", value: game, inline: true },
              { name: "Adapter", value: adapter, inline: false },
              { name: "Ringkasan", value: summary, inline: false },
            ],
            timestamp: new Date().toISOString(),
          },
        ],
      }
    : {
        signature,
        app_version: version,
        game,
        adapter,
        summary,
      };

  const resp = await fetch(env.ADMIN_WEBHOOK_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(webhookBody),
  });

  if (!resp.ok) {
    return jsonResponse({ error: `Webhook gagal HTTP ${resp.status}` }, 502);
  }
  return jsonResponse({ ok: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return jsonResponse({}, 204);
    }

    const clientIp = request.headers.get("CF-Connecting-IP") || "local";

    if (request.method === "GET" && url.pathname === "/health") {
      const provider = env.GEMINI_API_KEY
        ? "gemini"
        : env.GROQ_API_KEY
          ? "groq"
          : "none";
      return jsonResponse({
        ok: true,
        provider,
        webhook_configured: Boolean(env.ADMIN_WEBHOOK_URL),
      });
    }

    if (request.method === "POST" && url.pathname === "/chat") {
      return handleChat(request, env, clientIp);
    }

    if (request.method === "POST" && url.pathname === "/report") {
      return handleReport(request, env, clientIp);
    }

    return jsonResponse({ error: "Not Found" }, 404);
  },
};
