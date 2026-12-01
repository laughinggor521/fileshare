import { SQL } from "bun";
import service from "./service.ts";

// 单个文件上限 50MB，总容量上限 2GB（Prisma 免费档的数据库存储）
const MAX_FILE_SIZE = 50 * 1024 * 1024;
const CAP_BYTES = 2147483648;

// ---- 数据库连接（懒加载：服务启动时不强制连库，首次访问数据库时才建连接）----

let sql: SQL | null = null;
let tableReady: Promise<void> | null = null;

function getSql(): SQL {
  if (sql) return sql;
  try {
    // 连接串来自 Composer 注入的依赖，不从 process.env 读
    const { db } = service.load();
    sql = new SQL({ url: db.url, max: 1, idleTimeout: 10, prepare: false });
    return sql;
  } catch {
    throw new Error("数据库未连接");
  }
}

async function ensureTable(): Promise<void> {
  if (!tableReady) {
    tableReady = (async () => {
      const db = getSql();
      await db`
        CREATE TABLE IF NOT EXISTS files (
          id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
          code text UNIQUE NOT NULL,
          filename text NOT NULL,
          mime text NOT NULL DEFAULT 'application/octet-stream',
          size int NOT NULL,
          data bytea NOT NULL,
          downloads int NOT NULL DEFAULT 0,
          created_at timestamptz NOT NULL DEFAULT now()
        )
      `;
    })().catch((err: unknown) => {
      // 建表失败就重置，下次访问数据库时再试；绝不能让服务启动崩掉
      tableReady = null;
      throw err;
    });
  }
  return tableReady;
}

// 启动时尽力建表一次，失败只记日志，不退出进程
void ensureTable().catch((err: unknown) => {
  console.error(
    "[文件快传] 启动时连接数据库失败，首次访问数据库时再试：",
    err instanceof Error ? err.message : err,
  );
});

// ---- 小工具 ----

const CODE_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";

function randomCode(): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => CODE_CHARS[b % CODE_CHARS.length]).join("");
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function errorPage(title: string, message: string, status = 404): Response {
  return new Response(
    `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><style>body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;max-width:560px;margin:15vh auto 0;padding:0 20px;color:#333;text-align:center}h1{font-size:22px}a{color:#2563eb}</style></head><body><h1>${title}</h1><p>${message}</p><p><a href="/">回文件快传首页</a></p></body></html>`,
    { status, headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

// 中文文件名：普通 filename 只放 ASCII 安全字符，真正的名字走 RFC 5987 的 filename*
function contentDisposition(filename: string): string {
  const ascii =
    filename.replace(/[^\x20-\x7E]/g, "_").replace(/["\\]/g, "_") || "download";
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}

// ---- 登录门（可选）：在控制台给本应用加环境变量 ACCESS_KEY 后启用 ----
// 没设 ACCESS_KEY 时不拦任何人（和原来一样公开）；设了之后，文件列表、上传、
// 下载、删除全部要先输对密钥。密钥只存在环境变量里，不写进代码。
// 登录成功后发一个 cookie，里面的令牌是密钥的 HMAC 签名，伪造不出来，
// 浏览器里也看不到密钥本身。改密钥 = 改环境变量后重新部署，老 cookie 自动失效。

const ACCESS_KEY = process.env.ACCESS_KEY || "";
const AUTH_COOKIE = "fs_auth";
const AUTH_MAX_AGE = 30 * 24 * 3600; // 登录保持 30 天

async function authToken(): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(ACCESS_KEY),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode("fileshare-login-v1"));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function cookieValue(req: Request, name: string): string | null {
  const header = req.headers.get("cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

async function isAuthed(req: Request): Promise<boolean> {
  if (!ACCESS_KEY) return true;
  const v = cookieValue(req, AUTH_COOKIE);
  if (!v) return false;
  return timingSafeEqual(v, await authToken());
}

function isHttps(req: Request): boolean {
  if (new URL(req.url).protocol === "https:") return true;
  return (req.headers.get("x-forwarded-proto") || "").split(",")[0].trim() === "https";
}

// 登录失败限速：同一 IP 连错 5 次，锁 5 分钟（内存计数，单实例够用）
const loginFails = new Map<string, { count: number; lockedUntil: number }>();

function loginLocked(ip: string): boolean {
  const rec = loginFails.get(ip);
  return !!rec && rec.lockedUntil > Date.now();
}

function noteLoginFail(ip: string): void {
  const rec = loginFails.get(ip) || { count: 0, lockedUntil: 0 };
  rec.count += 1;
  if (rec.count >= 5) {
    rec.lockedUntil = Date.now() + 5 * 60 * 1000;
    rec.count = 0;
  }
  loginFails.set(ip, rec);
}

function loginPage(next: string, error: string): Response {
  const errHtml = error ? `<p class="err">${error}</p>` : "";
  const nextField = next
    ? `<input type="hidden" name="next" value="${next.replace(/"/g, "&quot;")}">`
    : "";
  return new Response(
    `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>登录 · 文件快传</title><style>body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#f9fafb;color:#1f2937;margin:0}.box{max-width:340px;margin:14vh auto 0;background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:28px 24px}h1{font-size:20px;margin:0 0 6px}.sub{color:#6b7280;font-size:13px;margin:0 0 18px}label{font-size:13px;color:#374151}input[type=password]{width:100%;box-sizing:border-box;margin:8px 0 16px;padding:10px 12px;border:1px solid #d1d5db;border-radius:8px;font-size:15px}button{width:100%;padding:10px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:15px;cursor:pointer}button:hover{background:#1d4ed8}.err{color:#dc2626;font-size:13px;margin:0 0 12px}</style></head><body><div class="box"><h1>📁 文件快传</h1><p class="sub">这个站点需要密钥才能访问。</p>${errHtml}<form method="post" action="/login"><label>访问密钥<input type="password" name="key" required autofocus autocomplete="current-password"></label>${nextField}<button type="submit">登录</button></form></div></body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

async function handleLogin(req: Request, url: URL): Promise<Response> {
  if (req.method === "GET") {
    if (await isAuthed(req)) return Response.redirect(new URL("/", req.url), 302);
    const next = url.searchParams.get("next") || "";
    const err = url.searchParams.get("e") === "1" ? "密钥不对，请再试一次。" : "";
    return loginPage(next.startsWith("/") && !next.startsWith("//") ? next : "", err);
  }
  // POST：校验密钥
  const ip =
    (req.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "unknown";
  if (loginLocked(ip)) {
    return loginPage("", "试错次数太多，请 5 分钟后再试。");
  }
  let key = "";
  let next = "";
  try {
    const form = await req.formData();
    key = String(form.get("key") || "");
    next = String(form.get("next") || "");
  } catch {
    key = "";
  }
  if (!timingSafeEqual(key, ACCESS_KEY)) {
    noteLoginFail(ip);
    await new Promise((r) => setTimeout(r, 600)); // 失败拖一下，防爆破
    return Response.redirect(new URL("/login?e=1", req.url), 302);
  }
  loginFails.delete(ip);
  const token = await authToken();
  const dest =
    next.startsWith("/") && !next.startsWith("//") ? next : "/";
  const res = Response.redirect(new URL(dest, req.url), 302);
  const secure = isHttps(req) ? "; Secure" : "";
  res.headers.append(
    "Set-Cookie",
    `${AUTH_COOKIE}=${token}; HttpOnly; Path=/; Max-Age=${AUTH_MAX_AGE}; SameSite=Lax${secure}`,
  );
  return res;
}

function handleLogout(req: Request): Response {
  const res = Response.redirect(new URL("/login", req.url), 302);
  res.headers.append(
    "Set-Cookie",
    `${AUTH_COOKIE}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`,
  );
  return res;
}

// ---- 路由处理 ----

async function handleUpload(req: Request): Promise<Response> {
  let form: FormData;
  try {
    form = await req.formData();
  } catch {
    return json({ error: "上传内容不对，请重新选择文件" }, 400);
  }
  const file = form.get("file");
  if (!(file instanceof File)) {
    return json({ error: "没有收到文件，请重新选择" }, 400);
  }
  if (file.size === 0) {
    return json({ error: "不能上传空文件" }, 400);
  }
  if (file.size > MAX_FILE_SIZE) {
    return json({ error: "文件不能超过 50MB" }, 400);
  }
  const db = getSql();
  await ensureTable();
  const buffer = Buffer.from(await file.arrayBuffer());
  const filename = file.name || "未命名文件";
  const mime = file.type || "application/octet-stream";
  // 分享码 6 位随机，撞码就重抽，最多试 5 次
  for (let attempt = 0; attempt < 5; attempt++) {
    const code = randomCode();
    try {
      const rows = (await db`
        INSERT INTO files (code, filename, mime, size, data)
        VALUES (${code}, ${filename}, ${mime}, ${buffer.length}, ${buffer})
        RETURNING code
      `) as Array<{ code: string }>;
      const url = new URL(`/f/${rows[0].code}`, req.url).toString();
      return json({ code: rows[0].code, url });
    } catch (err) {
      if (err instanceof Error && /duplicate key|unique/i.test(err.message)) {
        continue;
      }
      throw err;
    }
  }
  return json({ error: "生成分享码失败，请重试" }, 500);
}

async function handleList(): Promise<Response> {
  const db = getSql();
  await ensureTable();
  const rows = (await db`
    SELECT code, filename, mime, size, downloads, created_at
    FROM files
    ORDER BY created_at DESC
  `) as Array<{
    code: string;
    filename: string;
    mime: string;
    size: number;
    downloads: number;
    created_at: Date | string;
  }>;
  return json(
    rows.map((r) => ({
      code: r.code,
      filename: r.filename,
      mime: r.mime,
      size: r.size,
      downloads: r.downloads,
      created_at:
        r.created_at instanceof Date
          ? r.created_at.toISOString()
          : r.created_at,
    })),
  );
}

async function handleStats(): Promise<Response> {
  const db = getSql();
  await ensureTable();
  const rows = (await db`
    SELECT COUNT(*)::int AS files, COALESCE(SUM(size), 0)::int AS bytes
    FROM files
  `) as Array<{ files: number; bytes: number }>;
  return json({ files: rows[0].files, bytes: rows[0].bytes, cap: CAP_BYTES });
}

async function handleDownload(code: string): Promise<Response> {
  const db = getSql();
  await ensureTable();
  const rows = (await db`
    UPDATE files SET downloads = downloads + 1
    WHERE code = ${code}
    RETURNING filename, mime, size, data
  `) as Array<{
    filename: string;
    mime: string;
    size: number;
    data: Buffer;
  }>;
  if (rows.length === 0) {
    return errorPage("文件不存在", "这个分享链接对应的文件不存在，或者已经被删除了。");
  }
  const f = rows[0];
  return new Response(new Uint8Array(f.data), {
    headers: {
      "Content-Type": f.mime,
      "Content-Disposition": contentDisposition(f.filename),
      "Content-Length": String(f.size),
    },
  });
}

async function handleDelete(code: string): Promise<Response> {
  const db = getSql();
  await ensureTable();
  const rows = (await db`
    DELETE FROM files WHERE code = ${code} RETURNING code
  `) as Array<{ code: string }>;
  if (rows.length === 0) {
    return json({ error: "文件不存在或已被删除" }, 404);
  }
  return json({ ok: true });
}

// ---- 首页（单页应用，内联 CSS/JS，不用构建步骤）----

const HOME_PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>文件快传</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; max-width: 760px; margin: 0 auto; padding: 24px 16px 64px; color: #1f2937; background: #f9fafb; }
  h1 { font-size: 26px; margin: 0 0 4px; }
  .sub { color: #6b7280; font-size: 14px; margin: 0 0 20px; }
  .storage { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; font-size: 14px; }
  .bar { height: 8px; background: #e5e7eb; border-radius: 4px; margin-top: 8px; overflow: hidden; }
  .bar > div { height: 100%; background: #2563eb; width: 0; }
  .drop { border: 2px dashed #93c5fd; border-radius: 12px; background: #eff6ff; padding: 36px 16px; text-align: center; cursor: pointer; margin-bottom: 8px; }
  .drop.over { border-color: #2563eb; background: #dbeafe; }
  .drop p { margin: 4px 0; }
  .drop .big { font-size: 17px; font-weight: 600; }
  .drop .small { color: #6b7280; font-size: 13px; }
  #msg { min-height: 20px; font-size: 14px; margin: 0 0 16px; color: #dc2626; }
  #msg.ok { color: #15803d; }
  .file { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px 16px; margin-bottom: 10px; }
  .file .name { font-weight: 600; word-break: break-all; }
  .file .meta { color: #6b7280; font-size: 13px; margin: 4px 0 8px; }
  .file .link { font-size: 13px; color: #2563eb; word-break: break-all; }
  .file .actions { margin-top: 8px; }
  button { border: 1px solid #d1d5db; background: #fff; border-radius: 6px; padding: 5px 12px; font-size: 13px; cursor: pointer; margin-right: 6px; }
  button:hover { background: #f3f4f6; }
  button.danger { color: #dc2626; border-color: #fecaca; }
  .empty { color: #9ca3af; text-align: center; padding: 24px 0; font-size: 14px; }
  .foot { color: #9ca3af; font-size: 12px; margin-top: 24px; text-align: center; }
</style>
</head>
<body>
<h1>📁 文件快传</h1>
<p class="sub">上传文件，得到一个分享链接，发给别人就能下载。单个文件不超过 50MB。</p>

<div class="storage">
  <span id="storageText">正在读取存储用量…</span>
  <div class="bar"><div id="storageBar"></div></div>
</div>

<div class="drop" id="drop">
  <p class="big">把文件拖到这里，或者点一下选择文件</p>
  <p class="small">单个文件不超过 50MB</p>
  <input type="file" id="picker" hidden>
</div>
<p id="msg"></p>

<div id="list"><p class="empty">正在加载文件列表…</p></div>

<p class="foot">跑在 Prisma Compute 免费档上 · 文件存在 Postgres 数据库里，总容量 2GB</p>

<script>
const $ = (id) => document.getElementById(id);
const drop = $("drop"), picker = $("picker"), msg = $("msg"), list = $("list");

function fmtSize(n) {
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + " MB";
  return (n / 1024 / 1024 / 1024).toFixed(2) + " GB";
}
function fmtTime(iso) {
  return new Date(iso).toLocaleString("zh-CN", { hour12: false });
}
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function showMsg(text, ok) {
  msg.textContent = text;
  msg.className = ok ? "ok" : "";
}

async function loadStats() {
  try {
    const r = await fetch("/api/stats");
    if (!r.ok) throw new Error();
    const s = await r.json();
    $("storageText").textContent = "已用 " + fmtSize(s.bytes) + " / " + fmtSize(s.cap) + "（共 " + s.files + " 个文件）";
    $("storageBar").style.width = Math.min(100, (s.bytes / s.cap) * 100) + "%";
  } catch {
    $("storageText").textContent = "存储用量暂时读不到";
  }
}

async function loadFiles() {
  try {
    const r = await fetch("/api/files");
    if (!r.ok) throw new Error();
    const files = await r.json();
    if (files.length === 0) {
      list.innerHTML = '<p class="empty">还没有上传过文件，传一个试试吧。</p>';
      return;
    }
    list.innerHTML = files.map((f) => {
      const url = location.origin + "/f/" + f.code;
      return '<div class="file" data-code="' + esc(f.code) + '">' +
        '<div class="name">' + esc(f.filename) + '</div>' +
        '<div class="meta">' + fmtSize(f.size) + " · " + fmtTime(f.created_at) + " · 已下载 " + f.downloads + " 次</div>" +
        '<div class="link">' + esc(url) + '</div>' +
        '<div class="actions">' +
          '<button data-act="copy" data-url="' + esc(url) + '">复制链接</button>' +
          '<button data-act="open" data-url="' + esc(url) + '">打开下载</button>' +
          '<button class="danger" data-act="del" data-code="' + esc(f.code) + '" data-name="' + esc(f.filename) + '">删除</button>' +
        "</div></div>";
    }).join("");
  } catch {
    list.innerHTML = '<p class="empty">文件列表暂时读不到，请刷新页面重试。</p>';
  }
}

async function uploadFile(file) {
  if (file.size > 50 * 1024 * 1024) {
    showMsg("文件不能超过 50MB");
    return;
  }
  showMsg("正在上传 " + file.name + "…", true);
  const form = new FormData();
  form.append("file", file);
  try {
    const r = await fetch("/api/upload", { method: "POST", body: form });
    const data = await r.json();
    if (!r.ok) {
      showMsg(data.error || "上传失败，请重试");
      return;
    }
    showMsg("上传成功！分享链接：" + data.url, true);
    loadFiles();
    loadStats();
  } catch {
    showMsg("上传失败，网络可能有问题，请重试");
  }
}

drop.addEventListener("click", () => picker.click());
picker.addEventListener("change", () => {
  if (picker.files[0]) uploadFile(picker.files[0]);
  picker.value = "";
});
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => {
  e.preventDefault();
  drop.classList.add("over");
}));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => {
  e.preventDefault();
  drop.classList.remove("over");
}));
drop.addEventListener("drop", (e) => {
  const f = e.dataTransfer.files[0];
  if (f) uploadFile(f);
});

list.addEventListener("click", async (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const act = btn.dataset.act;
  if (act === "copy") {
    try {
      await navigator.clipboard.writeText(btn.dataset.url);
      showMsg("链接已复制", true);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = btn.dataset.url;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showMsg("链接已复制", true);
    }
  } else if (act === "open") {
    window.open(btn.dataset.url, "_blank");
  } else if (act === "del") {
    if (!confirm("确定删除「" + btn.dataset.name + "」吗？删除后别人就打不开这个分享链接了。")) return;
    const r = await fetch("/api/files/" + encodeURIComponent(btn.dataset.code), { method: "DELETE" });
    if (r.ok) {
      showMsg("已删除", true);
      loadFiles();
      loadStats();
    } else {
      showMsg("删除失败，请重试");
    }
  }
});

loadStats();
loadFiles();
</script>
</body>
</html>`;

async function handleRequest(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const path = url.pathname;
  // 登录门：启用后，除 /login 本身外一切请求先验登录状态
  if (ACCESS_KEY) {
    if (path === "/login" && (req.method === "GET" || req.method === "POST")) {
      return await handleLogin(req, url);
    }
    if (path === "/logout" && req.method === "GET") {
      return handleLogout(req);
    }
    if (!(await isAuthed(req))) {
      if (path.startsWith("/api/")) {
        return json({ error: "请先登录" }, 401);
      }
      const to = new URL("/login", req.url);
      if (path !== "/") to.searchParams.set("next", path);
      return Response.redirect(to, 302);
    }
  }
  try {
    if (req.method === "GET" && path === "/") {
      const page = ACCESS_KEY
        ? HOME_PAGE.replace(
            '<p class="foot">',
            '<p class="foot"><a href="/logout" style="color:#9ca3af">退出登录</a> · ',
          )
        : HOME_PAGE;
      return new Response(page, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }
    if (req.method === "POST" && path === "/api/upload") {
      return await handleUpload(req);
    }
    if (req.method === "GET" && path === "/api/files") {
      return await handleList();
    }
    if (req.method === "GET" && path === "/api/stats") {
      return await handleStats();
    }
    if (req.method === "GET" && path.startsWith("/f/")) {
      const code = decodeURIComponent(path.slice(3));
      if (!code || code.includes("/")) {
        return errorPage("链接不对", "这个分享链接的格式不对，请检查链接是否完整。");
      }
      return await handleDownload(code);
    }
    if (req.method === "DELETE" && path.startsWith("/api/files/")) {
      const code = decodeURIComponent(path.slice("/api/files/".length));
      if (!code || code.includes("/")) {
        return json({ error: "链接不对" }, 400);
      }
      return await handleDelete(code);
    }
    return json({ error: "找不到这个地址" }, 404);
  } catch (err) {
    if (err instanceof Error && err.message === "数据库未连接") {
      console.error("[文件快传] 数据库未连接");
    } else {
      console.error("[文件快传]", err);
    }
    if (err instanceof Error && err.message === "数据库未连接") {
      if (path.startsWith("/f/")) {
        return errorPage("数据库未连接", "数据库暂时连不上，请稍后再试。", 503);
      }
      return json({ error: "数据库未连接，请稍后再试" }, 503);
    }
    if (path.startsWith("/f/")) {
      return errorPage("服务器出错", "服务器开小差了，请稍后再试。", 500);
    }
    return json({ error: "服务器出错，请稍后再试" }, 500);
  }
}

// 端口读 service.port()；在 Composer 环境外直接运行时才回落到 3000
let port = 3000;
try {
  port = service.port();
} catch {
  port = Number(process.env.PORT) || 3000;
}

Bun.serve({
  port,
  hostname: "0.0.0.0",
  fetch: handleRequest,
});

console.log(`[文件快传] 已启动，监听 0.0.0.0:${port}`);
