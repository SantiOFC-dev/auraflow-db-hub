const http = require("http");
const fs = require("fs");
const path = require("path");
const { execSync, execFileSync } = require("child_process");
function pgq(info, flags, sql){ return execFileSync("docker", ["exec","-i",info.container,"psql","-U",info.user,"-d",info.db].concat(flags.split(" ").filter(Boolean),["-c",sql])); }
const { DatabaseSync } = require("node:sqlite");

const PORT = 8082;
const MASTER_PASSWORD = process.env.MASTER_PASSWORD || "";
const crypto = require("crypto");

function loadEnvValue(filePath, key) {
  try {
    const lines = fs.readFileSync(filePath, "utf8").split("\n");
    for (const line of lines) {
      if (line.startsWith(key + "=")) return line.slice(key.length + 1).trim();
    }
  } catch {}
  return "";
}

const DB_SESSION_TOKEN = process.env.DB_SESSION_TOKEN || loadEnvValue("/etc/auraflow/db_hub.env", "DB_SESSION_TOKEN") || crypto.randomBytes(32).toString("hex");
const SUPER_PANEL_TOKEN = process.env.SUPER_TOKEN || loadEnvValue("/etc/auraflow/super_panel.env", "SUPER_TOKEN");

const DATABASES = {
  app: {
    id: "app",
    name: "AuraFlow App SaaS (Multi-Inquilino)",
    type: "sqlite",
    path: "/root/auraflow-app-portal/data/app.db",
    desc: "Usuarios, pruebas de 24h, bots de clientes, facturas emitidas y productos.",
    badge: "SaaS Central",
    color: "sky"
  },
  facturador: {
    id: "facturador",
    name: "Facturador Hacienda CR v4.4",
    type: "sqlite",
    path: "/root/auraflow-facturador/data/facturador.db",
    desc: "Emisor Hacienda, llaves criptográficas, clientes y facturas oficiales.",
    badge: "Hacienda v4.4",
    color: "emerald"
  },
  auraflow: {
    id: "auraflow",
    name: "AuraFlow Core CRM & Leads",
    type: "sqlite",
    path: "/root/aura-flow-tech/backend/aura_flow.db",
    desc: "Leads de WhatsApp, subdominios, flujos de bot, citas y visitas.",
    badge: "CRM & Radar",
    color: "cyan"
  },
  prospectos: {
    id: "prospectos",
    name: "Prospectos & Cotizaciones",
    type: "sqlite",
    path: "/root/aura-flow-tech/backend/prospectos.db",
    desc: "Cotizaciones de clientes y solicitudes registradas.",
    badge: "Cotizador",
    color: "blue"
  },
  agents: {
    id: "agents",
    name: "AuraAgent Studio & OpenClaw",
    type: "sqlite",
    path: "/root/aura-agent-framework/aura_agents.db",
    desc: "Agentes autónomos, herramientas de código, memoria y apps generadas.",
    badge: "IA Agents",
    color: "purple"
  },
  reycom: {
    id: "reycom",
    name: "Reycom FTTH NAPs & Fibra",
    type: "sqlite",
    path: "/root/aura-agent-framework/reycom_naps_local.db",
    desc: "Puntos de red, cajas NAP, troncales de fibra óptica y factibilidad.",
    badge: "FTTH ISP",
    color: "amber"
  },
  radio: {
    id: "radio",
    name: "AuraFlow Radio PTT Táctico",
    type: "sqlite",
    path: "/root/auraflow-radio/data/auraflow_radio.db",
    desc: "Canales de radio, transmisiones Push-To-Talk y coordenadas GPS.",
    badge: "PTT GPS",
    color: "orange"
  },
  wanderalbum: {
    id: "wanderalbum",
    name: "Wander Album Multimedia",
    type: "sqlite",
    path: "/root/wander-album/data/wanderalbum.db",
    desc: "Álbumes de fotos, lugares geolocalizados y recuerdos.",
    badge: "Multimedia",
    color: "pink"
  },
  evangelizacion: {
    id: "evangelizacion",
    name: "Pulso de Fe Ministerio",
    type: "sqlite",
    path: "/root/sitio-evangelizacion/data/evangelizacion.db",
    desc: "Peticiones de oración, testimonios, suscriptores de Telegram.",
    badge: "Ministerio",
    color: "indigo"
  },
  ops_audit: {
    id: "ops_audit",
    name: "VPS Command Hub Telemetría",
    type: "sqlite",
    path: "/root/vps-command-hub/ops_audit.db",
    desc: "Auditoría de operaciones del sistema, reinicios y logs de hardware.",
    badge: "SysOps",
    color: "slate"
  },
  support_agent: {
    id: "support_agent",
    name: "Soporte Autónomo IA",
    type: "sqlite",
    path: "/root/auraflow-support-agent/support_agent.db",
    desc: "Correos procesados automáticamente y campañas activas.",
    badge: "Email IA",
    color: "teal"
  },
  pg_umami: {
    id: "pg_umami",
    name: "PostgreSQL: Umami Web Analytics",
    type: "postgres",
    container: "umami-db",
    user: "umami",
    db: "umami",
    desc: "Métricas de analítica web, páginas vistas, eventos y sesiones.",
    badge: "PostgreSQL 16",
    color: "emerald"
  }
};

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 5 * 1024 * 1024) {
        req.destroy();
        reject(new Error("Body too large"));
      }
    });
    req.on("end", () => {
      if (!body) return resolve({});
      try {
        resolve(JSON.parse(body));
      } catch (e) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "https://db.auraflowtech.lat",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, Cookie",
  });
  res.end(JSON.stringify(data));
}

function checkAuth(req) {
  const cookieHeader = req.headers.cookie || "";

  // 1. Check rotated local session cookie
  const localMatch = cookieHeader.match(/(?:^|;\s*)af_db_session=([^;]+)/);
  if (localMatch && localMatch[1] === DB_SESSION_TOKEN) {
    return true;
  }

  // 1b. Check Super Panel master cookie
  const superMatch = cookieHeader.match(/(?:^|;\s*)aura_super_auth=([^;]+)/);
  if (SUPER_PANEL_TOKEN && superMatch && superMatch[1] === SUPER_PANEL_TOKEN) {
    return true;
  }

  // 2. Check SSO cookie from app.auraflowtech.lat
  const match = cookieHeader.match(/af_token=([^;]+)/);
  if (match) {
    try {
      const appDb = new DatabaseSync("/root/auraflow-app-portal/data/app.db", { readOnly: true });
      const row = appDb.prepare(`
        SELECT users.is_admin 
        FROM sessions 
        JOIN users ON sessions.user_id = users.id 
        WHERE sessions.token = ? AND sessions.expires_at > datetime('now')
      `).get(match[1]);
      appDb.close();
      if (row && row.is_admin === 1) return true;
    } catch (e) {}
  }

  return false;
}

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "https://db.auraflowtech.lat",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, Cookie",
    });
    return res.end();
  }

  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const pathname = url.pathname;

  // Serve static UI
  if (pathname === "/" || pathname === "/index.html") {
    const indexPath = path.join(__dirname, "public", "index.html");
    if (fs.existsSync(indexPath)) {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
      return fs.createReadStream(indexPath).pipe(res);
    }
  }

  // Auth: Login
  if (req.method === "POST" && pathname === "/api/auth/login") {
    const body = await parseJsonBody(req);
    if (body.password === MASTER_PASSWORD) {
      res.setHeader("Set-Cookie", `af_db_session=${DB_SESSION_TOKEN}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=86400`);
      return sendJson(res, 200, { ok: true, user: "Ing. Santiago Delgado Leiva" });
    }
    return sendJson(res, 401, { error: "Contraseña incorrecta." });
  }

  // Auth: Check status
  if (req.method === "GET" && pathname === "/api/auth/status") {
    const isAuthed = checkAuth(req);
    return sendJson(res, 200, { authenticated: isAuthed, user: isAuthed ? "Ing. Santiago Delgado Leiva" : null });
  }

  // Auth: Logout
  if (req.method === "POST" && pathname === "/api/auth/logout") {
    res.setHeader("Set-Cookie", "af_db_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
    return sendJson(res, 200, { ok: true });
  }

  // Protected API routes below
  if (!checkAuth(req)) {
    return sendJson(res, 401, { error: "No autorizado. Inicia sesión con tu contraseña maestra." });
  }

  // 1. List all databases
  if (req.method === "GET" && pathname === "/api/databases") {
    const list = [];
    for (const [key, dbInfo] of Object.entries(DATABASES)) {
      let sizeBytes = 0;
      let tableCount = 0;
      let status = "ONLINE";

      if (dbInfo.type === "sqlite") {
        if (fs.existsSync(dbInfo.path)) {
          sizeBytes = fs.statSync(dbInfo.path).size;
          try {
            const db = new DatabaseSync(dbInfo.path, { readOnly: true });
            const tables = db.prepare("SELECT COUNT(*) as c FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").get();
            tableCount = tables?.c || 0;
            db.close();
          } catch (e) {
            status = "ERROR: " + e.message;
          }
        } else {
          status = "NOT_FOUND";
        }
      } else if (dbInfo.type === "postgres") {
        try {
          const out = pgq(dbInfo, "-t", `SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';`).toString().trim();
          tableCount = parseInt(out, 10) || 0;
          sizeBytes = 1024 * 1024 * 15; // aprox
        } catch (e) {
          status = "DOCKER_OFFLINE";
        }
      }

      list.push({
        id: dbInfo.id,
        name: dbInfo.name,
        type: dbInfo.type,
        desc: dbInfo.desc,
        badge: dbInfo.badge,
        color: dbInfo.color,
        size_kb: Math.round(sizeBytes / 1024),
        table_count: tableCount,
        status,
      });
    }
    return sendJson(res, 200, { ok: true, databases: list });
  }

  // 2. List tables of a database
  if (req.method === "GET" && pathname.startsWith("/api/database/") && pathname.endsWith("/tables")) {
    const dbKey = pathname.split("/")[3];
    const dbInfo = DATABASES[dbKey];
    if (!dbInfo) return sendJson(res, 404, { error: "Base de datos no encontrada." });

    if (dbInfo.type === "sqlite") {
      try {
        const db = new DatabaseSync(dbInfo.path, { readOnly: true });
        const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
        const result = tables.map((t) => {
          let count = 0;
          try {
            count = db.prepare(`SELECT COUNT(*) as c FROM "${t.name}"`).get()?.c || 0;
          } catch (e) {}
          const columns = db.prepare(`PRAGMA table_info("${t.name}")`).all();
          return {
            name: t.name,
            count,
            columns: columns.map((c) => ({ name: c.name, type: c.type, notnull: c.notnull, pk: c.pk })),
          };
        });
        db.close();
        return sendJson(res, 200, { ok: true, db: dbInfo.name, tables: result });
      } catch (err) {
        return sendJson(res, 500, { error: err.message });
      }
    } else if (dbInfo.type === "postgres") {
      try {
        const out = pgq(dbInfo, "-t -A", `SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;`).toString().trim();
        const tableNames = out.split("\n").filter(Boolean);
        const result = tableNames.map((t) => {
          let count = 0;
          try {
            const countOut = pgq(dbInfo, "-t -A", `SELECT count(*) FROM "${t}";`).toString().trim();
            count = parseInt(countOut, 10) || 0;
          } catch (e) {}
          return { name: t, count, columns: [] };
        });
        return sendJson(res, 200, { ok: true, db: dbInfo.name, tables: result });
      } catch (err) {
        return sendJson(res, 500, { error: err.message });
      }
    }
  }

  // 3. Get table rows (pagination, search)
  if (req.method === "GET" && pathname.startsWith("/api/database/") && pathname.includes("/table/")) {
    const parts = pathname.split("/");
    const dbKey = parts[3];
    const tableName = decodeURIComponent(parts[5]);
    if (!/^[A-Za-z0-9_.-]+$/.test(tableName)) return sendJson(res, 400, { error: "invalid table name" });
    const dbInfo = DATABASES[dbKey];
    if (!dbInfo) return sendJson(res, 404, { error: "Base de datos no encontrada." });

    const page = parseInt(url.searchParams.get("page") || "1", 10);
    const limit = parseInt(url.searchParams.get("limit") || "50", 10);
    const offset = (page - 1) * limit;

    if (dbInfo.type === "sqlite") {
      try {
        const db = new DatabaseSync(dbInfo.path, { readOnly: true });
        const total = db.prepare(`SELECT COUNT(*) as c FROM "${tableName}"`).get()?.c || 0;
        const rows = db.prepare(`SELECT * FROM "${tableName}" LIMIT ? OFFSET ?`).all(limit, offset);
        const columns = db.prepare(`PRAGMA table_info("${tableName}")`).all();
        db.close();

        return sendJson(res, 200, {
          ok: true,
          table: tableName,
          total,
          page,
          limit,
          columns: columns.map(c => c.name),
          rows
        });
      } catch (err) {
        return sendJson(res, 500, { error: err.message });
      }
    } else if (dbInfo.type === "postgres") {
      try {
        const countOut = pgq(dbInfo, "-t -A", `SELECT count(*) FROM "${tableName}";`).toString().trim();
        const total = parseInt(countOut, 10) || 0;

        const jsonOut = pgq(dbInfo, "-t -A", `SELECT json_agg(t) FROM (SELECT * FROM "${tableName}" LIMIT ${limit} OFFSET ${offset}) t;`).toString().trim();
        let rows = [];
        try {
          rows = JSON.parse(jsonOut) || [];
        } catch (e) {}

        const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
        return sendJson(res, 200, { ok: true, table: tableName, total, page, limit, columns, rows });
      } catch (err) {
        return sendJson(res, 500, { error: err.message });
      }
    }
  }

  // 4. Run arbitrary SQL query
  if (req.method === "POST" && pathname.startsWith("/api/database/") && pathname.endsWith("/query")) {
    const dbKey = pathname.split("/")[3];
    const dbInfo = DATABASES[dbKey];
    if (!dbInfo) return sendJson(res, 404, { error: "Base de datos no encontrada." });

    const body = await parseJsonBody(req);
    const sql = (body.sql || "").trim();
    if (!sql) return sendJson(res, 400, { error: "Consulta SQL requerida." });

    const startTime = Date.now();

    if (dbInfo.type === "sqlite") {
      try {
        const db = new DatabaseSync(dbInfo.path);
        const isSelect = /^(SELECT|PRAGMA|EXPLAIN)/i.test(sql);
        if (isSelect) {
          const rows = db.prepare(sql).all();
          const elapsedMs = Date.now() - startTime;
          db.close();
          return sendJson(res, 200, { ok: true, type: "SELECT", count: rows.length, rows, elapsed_ms: elapsedMs });
        } else {
          const info = db.prepare(sql).run();
          const elapsedMs = Date.now() - startTime;
          db.close();
          return sendJson(res, 200, {
            ok: true,
            type: "EXECUTE",
            changes: info.changes,
            lastInsertRowid: info.lastInsertRowid,
            elapsed_ms: elapsedMs
          });
        }
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    } else if (dbInfo.type === "postgres") {
      try {
        const safeSql = sql;
        const jsonOut = pgq(dbInfo, "-t -A", `SELECT json_agg(t) FROM (${safeSql}) t;`).toString().trim();
        const elapsedMs = Date.now() - startTime;
        let rows = [];
        try { rows = JSON.parse(jsonOut) || []; } catch (e) {}
        return sendJson(res, 200, { ok: true, type: "SELECT", count: rows.length, rows, elapsed_ms: elapsedMs });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
  }

  // 5. Download SQLite Backup
  if (req.method === "GET" && pathname.startsWith("/api/database/") && pathname.endsWith("/download")) {
    const dbKey = pathname.split("/")[3];
    const dbInfo = DATABASES[dbKey];
    if (!dbInfo || dbInfo.type !== "sqlite" || !fs.existsSync(dbInfo.path)) {
      return sendJson(res, 404, { error: "Archivo de base de datos no disponible para descarga directa." });
    }

    const stat = fs.statSync(dbInfo.path);
    res.writeHead(200, {
      "Content-Type": "application/x-sqlite3",
      "Content-Length": stat.size,
      "Content-Disposition": `attachment; filename="${dbKey}_backup_${Date.now()}.sqlite"`,
    });
    fs.createReadStream(dbInfo.path).pipe(res);
    return;
  }

  return sendJson(res, 404, { error: "Ruta no encontrada." });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`🚀 AuraFlow VPS Database Hub v1.0 corriendo en http://127.0.0.1:${PORT}`);
});
