# DPing Proxy (100% Gratis — Render atau Cloudflare Worker)

Proxy ringan tanpa dependensi eksternal ini menjaga **API key AI** dan **URL Discord Webhook** tetap aman di sisi server (bukan di dalam `dping.exe` atau GitHub publik).

> **Catatan ISP Indonesia:** beberapa ISP (seperti XL Axiata) memblokir domain `*.workers.dev` via DNS. Karena itu, **Render** (`*.onrender.com`) lebih disarankan untuk pengguna Indonesia tanpa custom domain.

## Opsi 1 (Disarankan): Deploy Gratis ke Render

1. Buka https://dashboard.render.com → **New +** → **Web Service**.
2. Pilih repositori GitHub **`Diimsx/DPing`**.
3. Isi konfigurasi berikut:
   - **Name:** `dping-proxy`
   - **Root Directory:** `worker`
   - **Runtime:** `Node`
   - **Build Command:** *(kosongkan)*
   - **Start Command:** `node server.js`
   - **Instance Type:** `Free`
4. Di bagian **Environment Variables**, tambahkan:
   - `GROQ_API_KEY` *(gratis di https://console.groq.com/keys)* **atau** `GEMINI_API_KEY` *(gratis di https://aistudio.google.com/apikey)*.
   - `ADMIN_WEBHOOK_URL` *(URL Discord Webhook channel laporan Anda)*.
   - *(Opsional)* `GROQ_MODEL` (default: `openai/gpt-oss-20b`) atau `GEMINI_MODEL` (default: `gemini-2.5-flash`).
5. Klik **Create Web Service**, tunggu status **Live**, lalu cek `https://<nama-service>.onrender.com/health`.

## Opsi 2: Deploy ke Cloudflare Worker (jika memakai Custom Domain)

1. Buka https://dash.cloudflare.com → **Workers & Pages** → **Create application** → **Start with Hello World!** (`dping-proxy`).
2. Klik **Edit code**, tempel isi [src/index.js](src/index.js), lalu **Deploy**.
3. Tambahkan **Secret** `GROQ_API_KEY` (atau `GEMINI_API_KEY`) dan `ADMIN_WEBHOOK_URL` di **Settings → Variables and Secrets**.
4. Hubungkan **Custom Domain** di tab **Domains** bila ISP pengguna memblokir `*.workers.dev`.
