import { zValidator } from "@hono/zod-validator";
import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/d1";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { z } from "zod";
import * as schema from "./schema";

type Bindings = Env;
const app = new Hono<{ Bindings: Bindings }>();
const repositorySchema = z.object({
  name: z.string().min(1).max(200),
  local_path: z.string().min(1).max(1024),
});
const endpointSchema = z.object({
  hostname: z
    .string()
    .min(1)
    .max(253)
    .regex(/^[a-zA-Z0-9.-]+$/),
  port: z.number().int().min(1).max(65535),
  authorized: z.literal(true),
  owner: z.string().max(200).optional(),
});
const riskSchema = z.object({
  asset_id: z.string().min(1),
  confidentiality_lifetime: z.number().min(0).max(100).optional(),
  sensitivity: z.number().min(0).max(100).optional(),
  network_exposure: z.number().min(0).max(100).optional(),
  business_criticality: z.number().min(0).max(100).optional(),
  migration_lead_time: z.number().min(0).max(100).optional(),
});
const migrationSchema = z.object({
  status: z.enum([
    "planned",
    "in_progress",
    "blocked",
    "complete",
    "exception",
  ]),
  owner: z.string().max(200).optional(),
  due_date: z.string().date().optional(),
});
const scanSchema = z.object({
  kind: z.enum(["repository", "tls"]),
  target_id: z.string().min(1).max(200),
});
function responseError(
  code: string,
  message: string,
  status: 400 | 401 | 403 | 404 | 409 | 500 | 503,
) {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}
async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
}
async function sameSecret(left: string, right: string): Promise<boolean> {
  const [a, b] = await Promise.all([digest(left), digest(right)]);
  let different = 0;
  for (let i = 0; i < a.length; i++) different |= a[i] ^ b[i];
  return different === 0;
}
app.use("/api/*", (c, next) =>
  cors({
    origin: c.env.CORS_ORIGIN,
    allowMethods: ["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allowHeaders: ["Authorization", "Content-Type", "Idempotency-Key"],
    maxAge: 600,
  })(c, next),
);
app.use("/api/*", async (c, next) => {
  const configured = c.env.API_BEARER_TOKEN;
  if (!configured)
    return responseError(
      "AUTH_NOT_CONFIGURED",
      "Set API_BEARER_TOKEN with Wrangler secrets before using the API.",
      503,
    );
  const header = c.req.header("Authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token || !(await sameSecret(token, configured)))
    return responseError(
      "UNAUTHORIZED",
      "A valid bearer token is required.",
      401,
    );
  await next();
});
app.use("/api/*", async (c, next) => {
  await c.env.DB.prepare(
    "INSERT OR IGNORE INTO workspaces (id,name) VALUES (?,?)",
  )
    .bind(c.env.WORKSPACE_ID, "Quantum Readiness")
    .run();
  await next();
});
app.get("/health", (c) =>
  c.json({ status: "ok", service: "quantum-readiness-api", schema: "1.0.0" }),
);
app.get("/api/v1/overview", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const w = c.env.WORKSPACE_ID;
  const [a, f, j, m] = await Promise.all([
    db
      .select({ count: sql<number>`count(*)` })
      .from(schema.assets)
      .where(eq(schema.assets.workspaceId, w)),
    db
      .select({ count: sql<number>`count(*)` })
      .from(schema.findings)
      .where(
        and(
          eq(schema.findings.workspaceId, w),
          eq(schema.findings.classification, "quantum-vulnerable"),
        ),
      ),
    db
      .select({ count: sql<number>`count(*)` })
      .from(schema.scanJobs)
      .where(eq(schema.scanJobs.workspaceId, w)),
    db
      .select({ count: sql<number>`count(*)` })
      .from(schema.migrationTasks)
      .where(
        and(
          eq(schema.migrationTasks.workspaceId, w),
          inArray(schema.migrationTasks.status, [
            "planned",
            "in_progress",
            "blocked",
          ]),
        ),
      ),
  ]);
  return c.json({
    assets: a[0]?.count ?? 0,
    quantum_vulnerable_findings: f[0]?.count ?? 0,
    scans: j[0]?.count ?? 0,
    open_migrations: m[0]?.count ?? 0,
    scope: "observed evidence only",
  });
});
app.get("/api/v1/assets", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const limit = Math.min(Number(c.req.query("limit") ?? 50), 100);
  const cursor = c.req.query("cursor");
  const rows = await db
    .select()
    .from(schema.assets)
    .where(
      cursor
        ? and(
            eq(schema.assets.workspaceId, c.env.WORKSPACE_ID),
            lt(schema.assets.id, cursor),
          )
        : eq(schema.assets.workspaceId, c.env.WORKSPACE_ID),
    )
    .orderBy(desc(schema.assets.id))
    .limit(limit + 1);
  const items = rows.slice(0, limit);
  return c.json({
    items,
    next_cursor: rows.length > limit ? (items.at(-1)?.id ?? null) : null,
  });
});
app.get("/api/v1/endpoints", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const rows = await db
    .select()
    .from(schema.endpoints)
    .where(eq(schema.endpoints.workspaceId, c.env.WORKSPACE_ID))
    .orderBy(desc(schema.endpoints.createdAt));
  return c.json({ items: rows });
});
app.post(
  "/api/v1/endpoints",
  zValidator("json", endpointSchema, (result, c) =>
    result.success
      ? undefined
      : responseError(
          "INVALID_REQUEST",
          "Endpoint must include an authorized DNS hostname, valid port, and explicit authorization.",
          400,
        ),
  ),
  async (c) => {
    const body = c.req.valid("json");
    const db = drizzle(c.env.DB, { schema });
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await db.insert(schema.endpoints).values({
      id,
      workspaceId: c.env.WORKSPACE_ID,
      hostname: body.hostname.toLowerCase(),
      port: body.port,
      authorized: 1,
      owner: body.owner ?? null,
      createdAt: now,
    });
    return c.json(
      {
        id,
        hostname: body.hostname.toLowerCase(),
        port: body.port,
        authorized: true,
      },
      201,
    );
  },
);
app.get("/api/v1/scans", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const rows = await db
    .select()
    .from(schema.scanJobs)
    .where(eq(schema.scanJobs.workspaceId, c.env.WORKSPACE_ID))
    .orderBy(desc(schema.scanJobs.createdAt))
    .limit(100);
  return c.json({ items: rows });
});
app.post(
  "/api/v1/scans",
  zValidator("json", scanSchema, (result, c) =>
    result.success
      ? undefined
      : responseError("INVALID_REQUEST", "Scan request is invalid.", 400),
  ),
  async (c) => {
    const body = c.req.valid("json");
    const db = drizzle(c.env.DB, { schema });
    if (body.kind === "tls") {
      const [target] = await db
        .select()
        .from(schema.endpoints)
        .where(
          and(
            eq(schema.endpoints.id, body.target_id),
            eq(schema.endpoints.workspaceId, c.env.WORKSPACE_ID),
            eq(schema.endpoints.authorized, 1),
          ),
        )
        .limit(1);
      if (!target)
        return responseError(
          "TARGET_NOT_AUTHORIZED",
          "Register and authorize the endpoint before scheduling a probe.",
          403,
        );
    }
    const idem = c.req.header("Idempotency-Key")?.slice(0, 128) ?? null;
    if (idem) {
      const [existing] = await db
        .select()
        .from(schema.scanJobs)
        .where(
          and(
            eq(schema.scanJobs.workspaceId, c.env.WORKSPACE_ID),
            eq(schema.scanJobs.idempotencyKey, idem),
          ),
        )
        .limit(1);
      if (existing) return c.json(existing, 200);
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await db.insert(schema.scanJobs).values({
      id,
      workspaceId: c.env.WORKSPACE_ID,
      kind: body.kind,
      targetId: body.target_id,
      status: "queued",
      idempotencyKey: idem,
      createdAt: now,
      updatedAt: now,
    });
    return c.json(
      { id, status: "queued", kind: body.kind, target_id: body.target_id },
      202,
    );
  },
);
app.post("/api/v1/scans/:id/cancel", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const id = c.req.param("id");
  const result = await db
    .update(schema.scanJobs)
    .set({ status: "cancelled", updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(schema.scanJobs.workspaceId, c.env.WORKSPACE_ID),
        eq(schema.scanJobs.id, id),
        eq(schema.scanJobs.status, "queued"),
      ),
    );
  return c.json({ id, cancelled: result.meta.changes === 1 });
});
app.get("/api/v1/migrations", async (c) => {
  const db = drizzle(c.env.DB, { schema });
  const rows = await db
    .select()
    .from(schema.migrationTasks)
    .where(eq(schema.migrationTasks.workspaceId, c.env.WORKSPACE_ID))
    .orderBy(desc(schema.migrationTasks.dueDate));
  return c.json({ items: rows });
});
app.patch(
  "/api/v1/migrations/:id",
  zValidator("json", migrationSchema, (result, c) =>
    result.success
      ? undefined
      : responseError("INVALID_REQUEST", "Migration update is invalid.", 400),
  ),
  async (c) => {
    const body = c.req.valid("json");
    const db = drizzle(c.env.DB, { schema });
    const result = await db
      .update(schema.migrationTasks)
      .set({
        status: body.status,
        owner: body.owner ?? null,
        dueDate: body.due_date ?? null,
        updatedAt: new Date().toISOString(),
      })
      .where(
        and(
          eq(schema.migrationTasks.workspaceId, c.env.WORKSPACE_ID),
          eq(schema.migrationTasks.id, c.req.param("id")),
        ),
      );
    if (result.meta.changes !== 1)
      return responseError("NOT_FOUND", "Migration task not found.", 404);
    return c.json({ id: c.req.param("id"), ...body });
  },
);
app.put(
  "/api/v1/assets/:id/risk-profile",
  zValidator("json", riskSchema, (result, c) =>
    result.success
      ? undefined
      : responseError(
          "INVALID_REQUEST",
          "Risk inputs must be in range 0–100.",
          400,
        ),
  ),
  async (c) => {
    const body = c.req.valid("json");
    if (body.asset_id !== c.req.param("id"))
      return responseError(
        "INVALID_REQUEST",
        "Asset identifier does not match request path.",
        400,
      );
    const db = drizzle(c.env.DB, { schema });
    const [asset] = await db
      .select({ id: schema.assets.id })
      .from(schema.assets)
      .where(
        and(
          eq(schema.assets.workspaceId, c.env.WORKSPACE_ID),
          eq(schema.assets.id, body.asset_id),
        ),
      )
      .limit(1);
    if (!asset) return responseError("NOT_FOUND", "Asset not found.", 404);
    const fields = [
      body.confidentiality_lifetime,
      body.sensitivity,
      body.network_exposure,
      body.business_criticality,
      body.migration_lead_time,
    ];
    const weights = [0.3, 0.25, 0.2, 0.15, 0.1];
    const missing = fields
      .map((v, i) => (v === undefined ? i : -1))
      .filter((v) => v >= 0);
    const score = missing.length
      ? null
      : fields.reduce<number>((sum, v, i) => sum + (v ?? 0) * weights[i], 0);
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const explanation = {
      weights,
      missing,
      provisional: missing.length > 0,
      meaning:
        "Deterministic prioritization from user-supplied inputs; not quantum attack probability.",
    };
    await db.insert(schema.riskAssessments).values({
      id,
      workspaceId: c.env.WORKSPACE_ID,
      assetId: body.asset_id,
      score,
      confidence: missing.length ? "provisional" : "complete",
      explanationJson: JSON.stringify(explanation),
      assessedAt: now,
    });
    return c.json({
      id,
      asset_id: body.asset_id,
      score,
      provisional: missing.length > 0,
      missing,
      explanation,
    });
  },
);
app.get("/api/v1/standards", async (c) => {
  const result = await c.env.DB.prepare(
    "SELECT id,title,publication_date,revision,official_url,registry_version,content_json FROM standards ORDER BY id",
  ).all();
  return c.json({ version: "1.0.0", entries: result.results });
});
app.get("/openapi.json", (c) =>
  c.json({
    openapi: "3.1.0",
    info: { title: "Quantum Readiness API", version: "1.0.0" },
    servers: [{ url: "/api/v1" }],
    security: [{ BearerAuth: [] }],
    components: {
      securitySchemes: { BearerAuth: { type: "http", scheme: "bearer" } },
    },
    paths: {
      "/overview": {
        get: {
          summary: "Workspace overview",
          responses: { "200": { description: "Observed inventory summary" } },
        },
      },
      "/assets": {
        get: {
          summary: "List cryptographic assets",
          responses: { "200": { description: "Cursor-paginated assets" } },
        },
      },
      "/endpoints": {
        get: {
          summary: "List authorized TLS endpoints",
          responses: {
            "200": { description: "Authorized endpoint inventory" },
          },
        },
      },
      "/scans": {
        get: { summary: "List scans" },
        post: { summary: "Queue a repository or endpoint scan" },
      },
      "/migrations": { get: { summary: "List migration tasks" } },
      "/assets/{id}/risk-profile": {
        put: { summary: "Record business risk inputs" },
      },
    },
  }),
);
app.notFound((c) => responseError("NOT_FOUND", "Route not found.", 404));
app.onError((error, c) => {
  console.error(
    JSON.stringify({
      level: "error",
      requestId: c.req.header("cf-ray") ?? crypto.randomUUID(),
      message: error.message,
    }),
  );
  return responseError(
    "INTERNAL_ERROR",
    "The request could not be completed.",
    500,
  );
});
export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledController, env: Bindings) {
    const now = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    await env.DB.prepare(
      "UPDATE scan_jobs SET status='failed', updated_at=? WHERE status IN ('claimed','running') AND updated_at < ?",
    )
      .bind(new Date().toISOString(), now)
      .run();
  },
} satisfies ExportedHandler<Bindings>;
