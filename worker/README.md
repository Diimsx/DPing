# DPing Cloudflare Worker Proxy (100% Gratis)

Proxy ringan ini menjaga **API key AI** dan **URL Discord Webhook** tetap aman di sisi server Cloudflare (bukan di dalam `dping.exe` atau GitHub publik). Paket gratis Cloudflare mencakup **100.000 request/hari** tanpa kartu kredit.

## Cara Deploy (2 Menit)

### Lewat Dashboard Cloudflare (Paling Mudah)
1. Buat akun gratis di https://dash.cloudflare.com → **Workers & Pages** → **Create Worker**.
2. Beri nama misalnya `dping-proxy`, klik **Deploy**, lalu klik **Edit Code**.
3. Salin seluruh isi [src/index.js](src/index.js) menggantikan kode default, lalu klik **Deploy**.
4. Buka **Settings → Variables and Secrets** → tambahkan **Secret** (bukan plain text!):
   - `GEMINI_API_KEY` *(gratis di https://aistudio.google.com/apikey)* **atau** `GROQ_API_KEY` *(gratis di https://console.groq.com/keys)*.
   - `ADMIN_WEBHOOK_URL` *(URL Discord Webhook channel laporan Anda)*.
5. Cek URL Worker Anda di browser: `https://dping-proxy.<subdomain>.workers.dev/health` — pastikan muncul `"ok": true`.

### Lewat CLI (Wrangler)
```powershell
cd worker
npx wrangler deploy
npx wrangler secret put GEMINI_API_KEY
npx wrangler secret put ADMIN_WEBHOOK_URL
```

Setelah deploy selesai, cukup masukkan URL `https://dping-proxy.<subdomain>.workers.dev` ke `DEFAULT_SERVICE_BASE_URL` di `src/config.rs` (atau kirimkan URL-nya ke developer/agent). **Jangan pernah commit API key atau URL webhook ke GitHub.**
