// MADAR Autopost — bundled single-file Worker (generated from src/*.js, no secrets)

// ===== src/crypto.js =====
// AES-GCM token encryption. Key material comes from the TOKEN_ENCRYPTION_KEY secret.
const enc = new TextEncoder();
const dec = new TextDecoder();
function b64(bytes) { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); }
function unb64(str) { const s = atob(str); const out = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i); return out; }
async function keyFrom(secret) {
  if (!secret) throw new Error("TOKEN_ENCRYPTION_KEY secret is not set");
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function encryptJson(secret, obj) {
  const key = await keyFrom(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function decryptJson(secret, sealed) {
  const key = await keyFrom(secret);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(sealed.iv) }, key, unb64(sealed.ct));
  return JSON.parse(dec.decode(pt));
}
async function sha256Hex(text) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, "0")).join("");
}
function randomToken(bytes = 32) {
  return b64(crypto.getRandomValues(new Uint8Array(bytes))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}
async function pkcePair() {
  const verifier = randomToken(48);
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(verifier));
  const challenge = b64(digest).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  return { verifier, challenge };
}

// ===== src/store.js =====
// Storage: Cloudflare KV in production (binding MADAR_KV), in-memory Map in tests/local.
// Connections are stored AES-GCM encrypted; posts are plain JSON (no secrets in posts).

class Store {
  constructor(env) {
    this.env = env || {};
    this.kv = this.env.MADAR_KV || null;
    this.mem = this.env.__mem || new Map();
  }
  async get(key) {
    if (this.kv) { const v = await this.kv.get(key); return v ? JSON.parse(v) : null; }
    return this.mem.has(key) ? JSON.parse(this.mem.get(key)) : null;
  }
  async put(key, value) {
    const s = JSON.stringify(value);
    if (this.kv) await this.kv.put(key, s); else this.mem.set(key, s);
  }
  async del(key) { if (this.kv) await this.kv.delete(key); else this.mem.delete(key); }

  async saveConnection(platform, data) {
    const sealed = await encryptJson(this.env.TOKEN_ENCRYPTION_KEY, data);
    await this.put("conn:" + platform, { platform, sealed, updatedAt: new Date().toISOString(),
      accountName: data.accountName || "", accountId: data.accountId || "" });
  }
  async getConnection(platform) {
    const row = await this.get("conn:" + platform);
    if (!row) return null;
    const data = await decryptJson(this.env.TOKEN_ENCRYPTION_KEY, row.sealed);
    return { ...data, platform, updatedAt: row.updatedAt };
  }
  async connectionMeta(platform) {
    const row = await this.get("conn:" + platform);
    return row ? { connected: true, accountName: row.accountName, accountId: row.accountId, updatedAt: row.updatedAt }
               : { connected: false };
  }
  async deleteConnection(platform) { await this.del("conn:" + platform); }

  async listPostIds() { return (await this.get("posts:index")) || []; }
  async savePost(post) {
    await this.put("post:" + post.id, post);
    const ids = await this.listPostIds();
    if (!ids.includes(post.id)) { ids.push(post.id); await this.put("posts:index", ids.slice(-2000)); }
  }
  async getPost(id) { return this.get("post:" + id); }
  async deletePost(id) {
    await this.del("post:" + id);
    const ids = (await this.listPostIds()).filter(x => x !== id);
    await this.put("posts:index", ids);
  }
  async listPosts() {
    const ids = await this.listPostIds();
    const out = [];
    for (const id of ids) { const p = await this.getPost(id); if (p) out.push(p); }
    return out.sort((a, b) => String(a.scheduledAt).localeCompare(String(b.scheduledAt)));
  }
  async saveState(state, data) { await this.put("oauth:" + state, { ...data, exp: Date.now() + 10 * 60 * 1000 }); }
  async takeState(state) {
    const row = await this.get("oauth:" + state);
    if (row) await this.del("oauth:" + state);
    if (!row || row.exp < Date.now()) return null;
    return row;
  }
}

// ===== src/platforms.js =====
// Official-API adapters. Endpoints/scopes per each platform's official developer docs (Dec 2026).
// Every adapter receives (post, conn, env, fetchImpl) and returns { remoteId, url } or throws
// an Error whose message is safe to show the user (never includes tokens).
const GRAPH = "v27.0";

const PLATFORMS = {
  instagram: { name: "Instagram", idEnv: "META_APP_ID", secretEnv: "META_APP_SECRET",
    note: "حساب Professional (Business/Creator). حسابات غيرك تحتاج App Review + Business Verification." },
  facebook: { name: "Facebook Page", idEnv: "META_APP_ID", secretEnv: "META_APP_SECRET",
    note: "صفحة Facebook فقط (مش بروفايل شخصي). صفحات غيرك تحتاج App Review." },
  threads: { name: "Threads", idEnv: "THREADS_APP_ID", secretEnv: "THREADS_APP_SECRET",
    note: "قبل App Review النشر لحسابات Testers فقط." },
  tiktok: { name: "TikTok", idEnv: "TIKTOK_CLIENT_KEY", secretEnv: "TIKTOK_CLIENT_SECRET",
    note: "قبل Audit النشر خاص SELF_ONLY لحسابات خاصة فقط (5 مستخدمين/يوم)." },
  youtube: { name: "YouTube", idEnv: "GOOGLE_CLIENT_ID", secretEnv: "GOOGLE_CLIENT_SECRET",
    note: "100 رفع/يوم للمشروع افتراضيًا. وضع Testing: refresh token ينتهي بعد 7 أيام." },
  pinterest: { name: "Pinterest", idEnv: "PINTEREST_APP_ID", secretEnv: "PINTEREST_APP_SECRET",
    note: "حساب Business. Trial = Pins Sandbox غير ظاهرة؛ Standard بفيديو OAuth للمراجعة." },
  x: { name: "X", idEnv: "X_CLIENT_ID", secretEnv: "X_CLIENT_SECRET",
    note: "مدفوع بالاستخدام: ‎$0.015‎ للمنشور و‎$0.200‎ لو فيه رابط (أسعار X المعلنة 2026)." },
  mock: { name: "Mock (اختبار)", idEnv: null, secretEnv: null, note: "منصة تجريبية محلية لإثبات الطابور والجدولة." },
};

function configured(env, platform) {
  const p = PLATFORMS[platform];
  if (!p) return false;
  if (platform === "mock") return env.ALLOW_MOCK === "1";
  return Boolean(env[p.idEnv] && env[p.secretEnv]);
}

async function req(fetchImpl, url, opts = {}) {
  const res = await fetchImpl(url, opts);
  const text = await res.text();
  let data = null; try { data = JSON.parse(text); } catch { /* plain text */ }
  if (!res.ok) {
    const msg = (data && (data.error?.message || data.error_description || data.message || data.error?.code)) || text.slice(0, 300);
    throw new Error(`HTTP ${res.status}: ${msg}`);
  }
  return data;
}
const form = obj => ({ method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams(Object.entries(obj).filter(([, v]) => v !== undefined && v !== null)).toString() });
const json = (obj, token) => ({ method: "POST",
  headers: { "content-type": "application/json", ...(token ? { authorization: "Bearer " + token } : {}) },
  body: JSON.stringify(obj) });
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------------- OAuth: authorize URLs ---------------- */
function authorizeUrl(platform, env, redirectUri, state, pkce) {
  const u = new URLSearchParams({ redirect_uri: redirectUri, state, response_type: "code" });
  switch (platform) {
    case "instagram":
      u.set("client_id", env.META_APP_ID);
      u.set("scope", "instagram_business_basic,instagram_business_content_publish");
      return "https://www.instagram.com/oauth/authorize?" + u;
    case "facebook":
      u.set("client_id", env.META_APP_ID);
      u.set("scope", "pages_show_list,pages_read_engagement,pages_manage_posts,publish_video");
      return `https://www.facebook.com/${GRAPH}/dialog/oauth?` + u;
    case "threads":
      u.set("client_id", env.THREADS_APP_ID);
      u.set("scope", "threads_basic,threads_content_publish");
      return "https://threads.com/oauth/authorize?" + u;
    case "tiktok":
      return "https://www.tiktok.com/v2/auth/authorize/?" + new URLSearchParams({
        client_key: env.TIKTOK_CLIENT_KEY, scope: "user.info.basic,video.publish,video.upload",
        response_type: "code", redirect_uri: redirectUri, state });
    case "youtube":
      return "https://accounts.google.com/o/oauth2/v2/auth?" + new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri, response_type: "code",
        scope: "https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.readonly",
        access_type: "offline", prompt: "consent", state });
    case "pinterest":
      u.set("client_id", env.PINTEREST_APP_ID);
      u.set("scope", "boards:read,boards:write,pins:read,pins:write,user_accounts:read");
      return "https://www.pinterest.com/oauth/?" + u;
    case "x":
      return "https://x.com/i/oauth2/authorize?" + new URLSearchParams({
        response_type: "code", client_id: env.X_CLIENT_ID, redirect_uri: redirectUri,
        scope: "tweet.read tweet.write users.read media.write offline.access", state,
        code_challenge: pkce.challenge, code_challenge_method: "S256" });
    default: throw new Error("Unknown platform " + platform);
  }
}

/* ---------------- OAuth: code exchange ---------------- */
async function exchangeCode(platform, env, code, redirectUri, pkceVerifier, fetchImpl = fetch) {
  let tok;
  if (platform === "instagram") {
    tok = await req(fetchImpl, "https://api.instagram.com/oauth/access_token",
      form({ client_id: env.META_APP_ID, client_secret: env.META_APP_SECRET, grant_type: "authorization_code", redirect_uri: redirectUri, code }));
    // Short-lived (1h) -> long-lived (60d, refreshable after 24h)
    const long = await req(fetchImpl, "https://graph.instagram.com/access_token?" + new URLSearchParams({
      grant_type: "ig_exchange_token", client_secret: env.META_APP_SECRET, access_token: tok.access_token }));
    const me = await req(fetchImpl, `https://graph.instagram.com/${GRAPH}/me?fields=user_id,username&access_token=${encodeURIComponent(long.access_token)}`);
    return { accessToken: long.access_token, expiresAt: Date.now() + (long.expires_in || 5184000) * 1000,
      accountId: String(me.user_id || tok.user_id || ""), accountName: me.username || "" };
  }
  if (platform === "facebook") {
    tok = await req(fetchImpl, `https://graph.facebook.com/${GRAPH}/oauth/access_token?` + new URLSearchParams({
      client_id: env.META_APP_ID, client_secret: env.META_APP_SECRET, redirect_uri: redirectUri, code }));
    const long = await req(fetchImpl, `https://graph.facebook.com/${GRAPH}/oauth/access_token?` + new URLSearchParams({
      grant_type: "fb_exchange_token", client_id: env.META_APP_ID, client_secret: env.META_APP_SECRET, fb_exchange_token: tok.access_token }));
    const pages = await req(fetchImpl, `https://graph.facebook.com/${GRAPH}/me/accounts?fields=id,name,access_token&access_token=${encodeURIComponent(long.access_token)}`);
    const page = (pages.data || [])[0];
    if (!page) throw new Error("لا توجد صفحة Facebook يديرها هذا الحساب — أنشئ صفحة أولًا");
    return { accessToken: page.access_token, userToken: long.access_token,
      accountId: page.id, accountName: page.name, pages: (pages.data || []).map(p => ({ id: p.id, name: p.name })) };
  }
  if (platform === "threads") {
    tok = await req(fetchImpl, "https://graph.threads.com/oauth/access_token",
      form({ client_id: env.THREADS_APP_ID, client_secret: env.THREADS_APP_SECRET, grant_type: "authorization_code", redirect_uri: redirectUri, code }));
    const long = await req(fetchImpl, "https://graph.threads.com/access_token?" + new URLSearchParams({
      grant_type: "th_exchange_token", client_secret: env.THREADS_APP_SECRET, access_token: tok.access_token }));
    const me = await req(fetchImpl, `https://graph.threads.com/v1.0/me?fields=id,username&access_token=${encodeURIComponent(long.access_token)}`);
    return { accessToken: long.access_token, expiresAt: Date.now() + (long.expires_in || 5184000) * 1000,
      accountId: String(me.id || tok.user_id || ""), accountName: me.username || "" };
  }
  if (platform === "tiktok") {
    tok = await req(fetchImpl, "https://open.tiktokapis.com/v2/oauth/token/",
      form({ client_key: env.TIKTOK_CLIENT_KEY, client_secret: env.TIKTOK_CLIENT_SECRET, code, grant_type: "authorization_code", redirect_uri: redirectUri }));
    return { accessToken: tok.access_token, refreshToken: tok.refresh_token,
      expiresAt: Date.now() + (tok.expires_in || 7200) * 1000, accountId: tok.open_id || "", accountName: "" };
  }
  if (platform === "youtube") {
    tok = await req(fetchImpl, "https://oauth2.googleapis.com/token",
      form({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, code, grant_type: "authorization_code", redirect_uri: redirectUri }));
    let accountName = "", accountId = "";
    try {
      const ch = await req(fetchImpl, "https://www.googleapis.com/youtube/v3/channels?part=snippet&mine=true",
        { headers: { authorization: "Bearer " + tok.access_token } });
      accountName = ch.items?.[0]?.snippet?.title || ""; accountId = ch.items?.[0]?.id || "";
    } catch { /* channel read is best-effort */ }
    return { accessToken: tok.access_token, refreshToken: tok.refresh_token,
      expiresAt: Date.now() + (tok.expires_in || 3600) * 1000, accountId, accountName };
  }
  if (platform === "pinterest") {
    const basic = btoa(`${env.PINTEREST_APP_ID}:${env.PINTEREST_APP_SECRET}`);
    tok = await req(fetchImpl, "https://api.pinterest.com/v5/oauth/token",
      { ...form({ grant_type: "authorization_code", code, redirect_uri: redirectUri, continuous_refresh: "true" }),
        headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + basic } });
    let accountName = "";
    try {
      const me = await req(fetchImpl, "https://api.pinterest.com/v5/user_account",
        { headers: { authorization: "Bearer " + tok.access_token } });
      accountName = me.username || "";
    } catch { /* best effort */ }
    const boards = await req(fetchImpl, "https://api.pinterest.com/v5/boards?page_size=25",
      { headers: { authorization: "Bearer " + tok.access_token } }).catch(() => ({ items: [] }));
    return { accessToken: tok.access_token, refreshToken: tok.refresh_token,
      expiresAt: Date.now() + (tok.expires_in || 2592000) * 1000, accountName,
      boards: (boards.items || []).map(b => ({ id: b.id, name: b.name })) };
  }
  if (platform === "x") {
    const basic = env.X_CLIENT_SECRET ? btoa(`${env.X_CLIENT_ID}:${env.X_CLIENT_SECRET}`) : null;
    tok = await req(fetchImpl, "https://api.x.com/2/oauth2/token",
      { ...form({ grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: pkceVerifier, client_id: env.X_CLIENT_ID }),
        headers: { "content-type": "application/x-www-form-urlencoded", ...(basic ? { authorization: "Basic " + basic } : {}) } });
    let accountName = "", accountId = "";
    try {
      const me = await req(fetchImpl, "https://api.x.com/2/users/me", { headers: { authorization: "Bearer " + tok.access_token } });
      accountName = me.data?.username || ""; accountId = me.data?.id || "";
    } catch { /* best effort */ }
    return { accessToken: tok.access_token, refreshToken: tok.refresh_token,
      expiresAt: Date.now() + (tok.expires_in || 7200) * 1000, accountId, accountName };
  }
  throw new Error("Unknown platform " + platform);
}

/* ---------------- Token refresh (called before publish when near expiry) ---------------- */
async function maybeRefresh(platform, conn, env, fetchImpl = fetch) {
  if (!conn.expiresAt || conn.expiresAt - Date.now() > 10 * 60 * 1000) return conn;
  if (platform === "instagram" || platform === "threads") {
    const host = platform === "instagram" ? "graph.instagram.com" : "graph.threads.com";
    const grant = platform === "instagram" ? "ig_refresh_token" : "th_refresh_token";
    const r = await req(fetchImpl, `https://${host}/refresh_access_token?grant_type=${grant}&access_token=${encodeURIComponent(conn.accessToken)}`);
    return { ...conn, accessToken: r.access_token, expiresAt: Date.now() + (r.expires_in || 5184000) * 1000 };
  }
  if (!conn.refreshToken) return conn; // publish will surface the real error
  if (platform === "youtube") {
    const r = await req(fetchImpl, "https://oauth2.googleapis.com/token",
      form({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, grant_type: "refresh_token", refresh_token: conn.refreshToken }));
    return { ...conn, accessToken: r.access_token, expiresAt: Date.now() + (r.expires_in || 3600) * 1000 };
  }
  if (platform === "tiktok") {
    const r = await req(fetchImpl, "https://open.tiktokapis.com/v2/oauth/token/",
      form({ client_key: env.TIKTOK_CLIENT_KEY, client_secret: env.TIKTOK_CLIENT_SECRET, grant_type: "refresh_token", refresh_token: conn.refreshToken }));
    return { ...conn, accessToken: r.access_token, refreshToken: r.refresh_token || conn.refreshToken,
      expiresAt: Date.now() + (r.expires_in || 7200) * 1000 };
  }
  if (platform === "pinterest") {
    const basic = btoa(`${env.PINTEREST_APP_ID}:${env.PINTEREST_APP_SECRET}`);
    const r = await req(fetchImpl, "https://api.pinterest.com/v5/oauth/token",
      { ...form({ grant_type: "refresh_token", refresh_token: conn.refreshToken, continuous_refresh: "true" }),
        headers: { "content-type": "application/x-www-form-urlencoded", authorization: "Basic " + basic } });
    return { ...conn, accessToken: r.access_token, refreshToken: r.refresh_token || conn.refreshToken,
      expiresAt: Date.now() + (r.expires_in || 2592000) * 1000 };
  }
  if (platform === "x") {
    const basic = env.X_CLIENT_SECRET ? btoa(`${env.X_CLIENT_ID}:${env.X_CLIENT_SECRET}`) : null;
    const r = await req(fetchImpl, "https://api.x.com/2/oauth2/token",
      { ...form({ grant_type: "refresh_token", refresh_token: conn.refreshToken, client_id: env.X_CLIENT_ID }),
        headers: { "content-type": "application/x-www-form-urlencoded", ...(basic ? { authorization: "Basic " + basic } : {}) } });
    return { ...conn, accessToken: r.access_token, refreshToken: r.refresh_token || conn.refreshToken,
      expiresAt: Date.now() + (r.expires_in || 7200) * 1000 };
  }
  return conn;
}

/* ---------------- Publish adapters ---------------- */
const caption = post => [post.text || post.caption || "", post.hashtags || ""].filter(Boolean).join("\n").trim();
const isVideo = post => post.mediaType === "video" || /\.(mp4|mov|webm)(\?|$)/i.test(post.mediaUrl || "");

async function publishInstagram(post, conn, env, f) {
  if (!post.mediaUrl) throw new Error("Instagram يحتاج رابط صورة/فيديو عام (mediaUrl)");
  const base = `https://graph.instagram.com/${GRAPH}/${conn.accountId}`;
  const body = isVideo(post)
    ? { media_type: "REELS", video_url: post.mediaUrl, caption: caption(post), access_token: conn.accessToken }
    : { image_url: post.mediaUrl, caption: caption(post), access_token: conn.accessToken };
  const container = await req(f, base + "/media", form(body));
  for (let i = 0; i < 20; i++) {
    const st = await req(f, `https://graph.instagram.com/${GRAPH}/${container.id}?fields=status_code&access_token=${encodeURIComponent(conn.accessToken)}`);
    if (st.status_code === "FINISHED") break;
    if (st.status_code === "ERROR") throw new Error("Instagram رفض معالجة الوسائط (ERROR)");
    await sleep(3000);
  }
  const pub = await req(f, base + "/media_publish", form({ creation_id: container.id, access_token: conn.accessToken }));
  return { remoteId: pub.id, url: "" };
}

async function publishFacebook(post, conn, env, f) {
  const base = `https://graph.facebook.com/${GRAPH}/${conn.accountId}`;
  let r;
  if (post.mediaUrl && isVideo(post)) {
    r = await req(f, base + "/videos", form({ file_url: post.mediaUrl, description: caption(post), access_token: conn.accessToken }));
  } else if (post.mediaUrl) {
    r = await req(f, base + "/photos", form({ url: post.mediaUrl, caption: caption(post), access_token: conn.accessToken }));
  } else {
    r = await req(f, base + "/feed", form({ message: caption(post), link: post.link || undefined, access_token: conn.accessToken }));
  }
  const id = r.post_id || r.id;
  return { remoteId: id, url: "https://www.facebook.com/" + id };
}

async function publishThreads(post, conn, env, f) {
  const base = `https://graph.threads.com/v1.0/${conn.accountId}`;
  const text = caption(post).slice(0, 500);
  const body = post.mediaUrl
    ? { media_type: isVideo(post) ? "VIDEO" : "IMAGE", [isVideo(post) ? "video_url" : "image_url"]: post.mediaUrl, text, access_token: conn.accessToken }
    : { media_type: "TEXT", text, auto_publish_text: "true", access_token: conn.accessToken };
  const container = await req(f, base + "/threads", form(body));
  if (!post.mediaUrl) return { remoteId: container.id, url: "" };
  for (let i = 0; i < 20; i++) {
    const st = await req(f, `https://graph.threads.com/v1.0/${container.id}?fields=status&access_token=${encodeURIComponent(conn.accessToken)}`);
    if (st.status === "FINISHED") break;
    if (st.status === "ERROR") throw new Error("Threads رفض معالجة الوسائط (ERROR)");
    await sleep(3000);
  }
  const pub = await req(f, base + "/threads_publish", form({ creation_id: container.id, access_token: conn.accessToken }));
  return { remoteId: pub.id, url: "" };
}

async function publishTikTok(post, conn, env, f) {
  if (!post.mediaUrl || !isVideo(post)) throw new Error("TikTok Direct Post يحتاج رابط فيديو عام على دومين موثّق في تطبيقك");
  const headers = { authorization: "Bearer " + conn.accessToken, "content-type": "application/json; charset=UTF-8" };
  const creator = await req(f, "https://open.tiktokapis.com/v2/post/publish/creator_info/query/",
    { method: "POST", headers, body: "{}" });
  const options = creator.data?.privacy_level_options || ["SELF_ONLY"];
  const privacy = post.privacy && options.includes(post.privacy) ? post.privacy
    : (options.includes("PUBLIC_TO_EVERYONE") ? "PUBLIC_TO_EVERYONE" : options[0]);
  const init = await req(f, "https://open.tiktokapis.com/v2/post/publish/video/init/", {
    method: "POST", headers, body: JSON.stringify({
      post_info: { title: caption(post).slice(0, 2200), privacy_level: privacy,
        disable_duet: false, disable_comment: false, disable_stitch: false },
      source_info: { source: "PULL_FROM_URL", video_url: post.mediaUrl } }) });
  const publishId = init.data?.publish_id;
  if (!publishId) throw new Error("TikTok لم يرجع publish_id");
  for (let i = 0; i < 20; i++) {
    const st = await req(f, "https://open.tiktokapis.com/v2/post/publish/status/fetch/",
      { method: "POST", headers, body: JSON.stringify({ publish_id: publishId }) });
    const s = st.data?.status;
    if (s === "PUBLISH_COMPLETE") return { remoteId: publishId, url: "" };
    if (s === "FAILED") throw new Error("TikTok فشل النشر: " + (st.data?.fail_reason || "FAILED"));
    await sleep(5000);
  }
  return { remoteId: publishId, url: "", note: "TikTok ما زال يعالج — تحقق من الحساب" };
}

async function publishYouTube(post, conn, env, f) {
  if (!post.mediaUrl || !isVideo(post)) throw new Error("YouTube يحتاج رابط فيديو عام (mediaUrl)");
  const media = await f(post.mediaUrl);
  if (!media.ok) throw new Error("تعذر جلب ملف الفيديو من mediaUrl: HTTP " + media.status);
  const bytes = await media.arrayBuffer();
  const title = (post.title || caption(post).split("\n")[0] || "MADAR video").slice(0, 100);
  const meta = { snippet: { title, description: caption(post).slice(0, 5000),
      tags: (post.hashtags || "").split(/\s+/).filter(Boolean).map(t => t.replace(/^#/, "")).slice(0, 15),
      categoryId: "22" },
    status: { privacyStatus: post.privacy || "public", selfDeclaredMadeForKids: false } };
  const session = await f("https://www.googleapis.com/upload/youtube/v3/videos?uploadType=resumable&part=snippet,status", {
    method: "POST", headers: { authorization: "Bearer " + conn.accessToken, "content-type": "application/json",
      "x-upload-content-length": String(bytes.byteLength), "x-upload-content-type": "video/*" },
    body: JSON.stringify(meta) });
  if (!session.ok) throw new Error("YouTube رفض بدء الرفع: HTTP " + session.status + " " + (await session.text()).slice(0, 300));
  const uploadUrl = session.headers.get("location");
  if (!uploadUrl) throw new Error("YouTube لم يرجع رابط رفع");
  const done = await req(f, uploadUrl, { method: "PUT", headers: { "content-type": "video/*" }, body: bytes });
  return { remoteId: done.id, url: "https://youtu.be/" + done.id };
}

async function publishPinterest(post, conn, env, f) {
  if (!post.mediaUrl) throw new Error("Pinterest يحتاج رابط صورة عام (mediaUrl)");
  const boardId = post.boardId || conn.boards?.[0]?.id;
  if (!boardId) throw new Error("لا توجد لوحة Pinterest — أنشئ Board ثم أعد الربط أو مرّر boardId");
  const r = await req(f, "https://api.pinterest.com/v5/pins", json({
    board_id: boardId, title: (post.title || caption(post).split("\n")[0]).slice(0, 100),
    description: caption(post).slice(0, 800), link: post.link || undefined,
    media_source: { source_type: "image_url", url: post.mediaUrl } }, conn.accessToken));
  return { remoteId: r.id, url: "https://www.pinterest.com/pin/" + r.id + "/" };
}

async function publishX(post, conn, env, f) {
  const body = { text: caption(post).slice(0, 280) };
  if (post.mediaUrl) {
    const media = await f(post.mediaUrl);
    if (!media.ok) throw new Error("تعذر جلب الوسائط: HTTP " + media.status);
    const bytes = new Uint8Array(await media.arrayBuffer());
    const mime = media.headers.get("content-type") || (isVideo(post) ? "video/mp4" : "image/jpeg");
    const category = isVideo(post) ? "tweet_video" : "tweet_image";
    const init = await req(f, "https://api.x.com/2/media/upload", json(
      { command: "INIT", media_type: mime, total_bytes: bytes.byteLength, media_category: category }, conn.accessToken));
    const mediaId = init.data?.id || init.media_id_string;
    const CHUNK = 1024 * 1024;
    for (let i = 0, seg = 0; i < bytes.byteLength; i += CHUNK, seg++) {
      const fd = new FormData();
      fd.append("command", "APPEND"); fd.append("media_id", mediaId);
      fd.append("segment_index", String(seg));
      fd.append("media", new Blob([bytes.slice(i, i + CHUNK)], { type: mime }));
      await req(f, "https://api.x.com/2/media/upload",
        { method: "POST", headers: { authorization: "Bearer " + conn.accessToken }, body: fd });
    }
    await req(f, "https://api.x.com/2/media/upload", json({ command: "FINALIZE", media_id: mediaId }, conn.accessToken));
    body.media = { media_ids: [String(mediaId)] };
  }
  const r = await req(f, "https://api.x.com/2/tweets", json(body, conn.accessToken));
  return { remoteId: r.data?.id, url: conn.accountName ? `https://x.com/${conn.accountName}/status/${r.data?.id}` : "" };
}

const ADAPTERS = {
  instagram: publishInstagram, facebook: publishFacebook, threads: publishThreads,
  tiktok: publishTikTok, youtube: publishYouTube, pinterest: publishPinterest, x: publishX,
  mock: async post => ({ remoteId: "mock-" + post.id, url: "https://example.invalid/mock/" + post.id }),
};

// ===== src/index.js =====
// MADAR Autopost — Cloudflare Worker: OAuth connect, scheduled queue, cron publisher.
// Secrets (wrangler secret put): MADAR_API_KEY, TOKEN_ENCRYPTION_KEY + per-platform app credentials.

const jsonRes = (obj, status = 200, env = {}) => new Response(JSON.stringify(obj), {
  status, headers: { "content-type": "application/json; charset=utf-8", ...cors(env) } });
function cors(env) {
  return { "access-control-allow-origin": env.ALLOWED_ORIGIN || "*",
    "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
    "access-control-allow-headers": "authorization,content-type" };
}
function authed(req, env) {
  return Boolean(env.MADAR_API_KEY) && req.headers.get("authorization") === "Bearer " + env.MADAR_API_KEY;
}
const nowIso = () => new Date().toISOString();

async function publishPost(store, post, env, fetchImpl = fetch) {
  post.status = "publishing"; post.attempts = (post.attempts || 0) + 1; post.updatedAt = nowIso();
  await store.savePost(post);
  try {
    let conn = await store.getConnection(post.platform);
    if (!conn && post.platform !== "mock") throw new Error("المنصة غير مربوطة — اربط الحساب أولًا من مَدار");
    if (conn) {
      const refreshed = await maybeRefresh(post.platform, conn, env, fetchImpl);
      if (refreshed.accessToken !== conn.accessToken) { conn = refreshed; await store.saveConnection(post.platform, conn); }
    }
    const result = await ADAPTERS[post.platform](post, conn || {}, env, fetchImpl);
    post.status = "published"; post.remoteId = result.remoteId || ""; post.remoteUrl = result.url || "";
    post.note = result.note || ""; post.error = ""; post.publishedAt = nowIso();
  } catch (e) {
    post.error = String(e.message || e).slice(0, 500);
    if (post.attempts < 3) {
      post.status = "scheduled";
      post.nextAttemptAt = new Date(Date.now() + post.attempts * 10 * 60 * 1000).toISOString();
    } else post.status = "failed";
  }
  post.updatedAt = nowIso();
  await store.savePost(post);
  return post;
}

async function runDue(env, fetchImpl = fetch, now = Date.now()) {
  const store = new Store(env);
  const posts = await store.listPosts();
  const due = posts.filter(p => p.status === "scheduled"
    && new Date(p.scheduledAt).getTime() <= now
    && (!p.nextAttemptAt || new Date(p.nextAttemptAt).getTime() <= now));
  const results = [];
  for (const post of due.slice(0, 20)) results.push(await publishPost(store, post, env, fetchImpl));
  return results;
}

function validatePost(input) {
  if (!PLATFORMS[input.platform]) throw new Error("platform غير معروفة: " + input.platform);
  const when = new Date(input.scheduledAt || Date.now());
  if (isNaN(when)) throw new Error("scheduledAt غير صالح");
  return { id: input.id || randomToken(12), platform: input.platform,
    text: String(input.text || input.caption || "").slice(0, 5000),
    hashtags: String(input.hashtags || "").slice(0, 1000),
    title: String(input.title || "").slice(0, 200),
    mediaUrl: input.mediaUrl || "", mediaType: input.mediaType || "",
    link: input.link || "", boardId: input.boardId || "", privacy: input.privacy || "",
    scheduledAt: when.toISOString(), status: "scheduled", attempts: 0,
    remoteId: "", remoteUrl: "", error: "", createdAt: nowIso(), updatedAt: nowIso() };
}

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(runDue(env)); },

  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    const store = new Store(env);
    if (req.method === "OPTIONS") return new Response(null, { headers: cors(env) });
    if (path === "/" || path === "/health")
      return jsonRes({ ok: true, service: "madar-autopost", time: nowIso() }, 200, env);

    // OAuth callback (platform redirects here; state is the credential)
    const cb = path.match(/^\/auth\/([a-z]+)\/callback$/);
    if (cb && req.method === "GET") {
      const platform = cb[1];
      const code = url.searchParams.get("code");
      const stateRow = await store.takeState(url.searchParams.get("state") || "");
      const back = (env.MADAR_URL || "https://sanadstores.github.io/madar/") + "#sec-autopost";
      if (!code || !stateRow || stateRow.platform !== platform)
        return Response.redirect(back + "?connect=failed", 302);
      try {
        const redirectUri = url.origin + `/auth/${platform}/callback`;
        const conn = await exchangeCode(platform, env, code, redirectUri, stateRow.verifier);
        await store.saveConnection(platform, conn);
        return Response.redirect(back + `?connect=ok&platform=${platform}`, 302);
      } catch (e) {
        return new Response("فشل الربط: " + String(e.message || e).slice(0, 300),
          { status: 400, headers: { "content-type": "text/plain; charset=utf-8" } });
      }
    }

    if (!authed(req, env)) return jsonRes({ error: "unauthorized — MADAR_API_KEY مطلوب" }, 401, env);

    if (path === "/api/status" && req.method === "GET") {
      const platforms = {};
      for (const [id, p] of Object.entries(PLATFORMS)) {
        platforms[id] = { name: p.name, configured: configured(env, id), note: p.note,
          ...(await store.connectionMeta(id)) };
      }
      const posts = await store.listPosts();
      return jsonRes({ platforms, counts: {
        scheduled: posts.filter(p => p.status === "scheduled").length,
        published: posts.filter(p => p.status === "published").length,
        failed: posts.filter(p => p.status === "failed").length } }, 200, env);
    }

    const start = path.match(/^\/api\/connect\/([a-z]+)$/);
    if (start && req.method === "POST") {
      const platform = start[1];
      if (!configured(env, platform))
        return jsonRes({ error: `بيانات تطبيق ${platform} غير مضبوطة في أسرار الـWorker بعد` }, 400, env);
      if (platform === "mock") {
        await store.saveConnection("mock", { accessToken: "mock", accountName: "mock-account" });
        return jsonRes({ connected: true, platform }, 200, env);
      }
      const state = randomToken(24);
      const pkce = platform === "x" ? await pkcePair() : null;
      await store.saveState(state, { platform, verifier: pkce?.verifier || "" });
      const redirectUri = url.origin + `/auth/${platform}/callback`;
      return jsonRes({ url: authorizeUrl(platform, env, redirectUri, state, pkce), redirectUri }, 200, env);
    }

    const disc = path.match(/^\/api\/connect\/([a-z]+)$/);
    if (disc && req.method === "DELETE") {
      await store.deleteConnection(disc[1]);
      return jsonRes({ disconnected: disc[1] }, 200, env);
    }

    if (path === "/api/posts" && req.method === "GET")
      return jsonRes({ posts: await store.listPosts() }, 200, env);

    if (path === "/api/posts" && req.method === "POST") {
      const body = await req.json().catch(() => null);
      const inputs = Array.isArray(body?.posts) ? body.posts : [body];
      const saved = [];
      try {
        for (const input of inputs) { const p = validatePost(input || {}); await store.savePost(p); saved.push(p); }
      } catch (e) { return jsonRes({ error: String(e.message || e) }, 400, env); }
      return jsonRes({ posts: saved }, 201, env);
    }

    const one = path.match(/^\/api\/posts\/([^/]+)(\/publish-now)?$/);
    if (one && req.method === "DELETE" && !one[2]) {
      await store.deletePost(decodeURIComponent(one[1]));
      return jsonRes({ deleted: one[1] }, 200, env);
    }
    if (one && req.method === "POST" && one[2]) {
      const post = await store.getPost(decodeURIComponent(one[1]));
      if (!post) return jsonRes({ error: "المنشور غير موجود" }, 404, env);
      return jsonRes({ post: await publishPost(store, post, env) }, 200, env);
    }

    if (path === "/api/run-due" && req.method === "POST") {
      const results = await runDue(env);
      return jsonRes({ ran: results.length, posts: results }, 200, env);
    }

    return jsonRes({ error: "not found" }, 404, env);
  },
};
