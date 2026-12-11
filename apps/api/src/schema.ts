import {
  index,
  integer,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

export const workspaces = sqliteTable("workspaces", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  createdAt: text("created_at").notNull(),
});
export const repositories = sqliteTable(
  "repositories",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    name: text("name").notNull(),
    localPath: text("local_path"),
    authorized: integer("authorized").notNull(),
    createdAt: text("created_at").notNull(),
  },
  (t) => [index("repositories_workspace_idx").on(t.workspaceId, t.createdAt)],
);
export const endpoints = sqliteTable(
  "endpoints",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    hostname: text("hostname").notNull(),
    port: integer("port").notNull(),
    authorized: integer("authorized").notNull(),
    owner: text("owner"),
    createdAt: text("created_at").notNull(),
  },
  (t) => [
    uniqueIndex("endpoints_workspace_target_idx").on(
      t.workspaceId,
      t.hostname,
      t.port,
    ),
    index("endpoints_workspace_idx").on(t.workspaceId, t.authorized),
  ],
);
export const scanJobs = sqliteTable(
  "scan_jobs",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    kind: text("kind").notNull(),
    targetId: text("target_id").notNull(),
    status: text("status").notNull(),
    idempotencyKey: text("idempotency_key"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (t) => [
    uniqueIndex("scan_jobs_workspace_idempotency_idx").on(
      t.workspaceId,
      t.idempotencyKey,
    ),
    index("scan_jobs_claim_idx").on(t.workspaceId, t.status, t.createdAt),
  ],
);
export const assets = sqliteTable(
  "assets",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    assetType: text("asset_type").notNull(),
    name: text("name").notNull(),
    purpose: text("purpose").notNull(),
    classification: text("classification").notNull(),
    confidence: text("confidence").notNull(),
    sourceType: text("source_type").notNull(),
    firstObservedAt: text("first_observed_at").notNull(),
    lastObservedAt: text("last_observed_at").notNull(),
  },
  (t) => [
    index("assets_workspace_class_idx").on(
      t.workspaceId,
      t.classification,
      t.purpose,
    ),
  ],
);
export const findings = sqliteTable(
  "findings",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    assetId: text("asset_id"),
    runId: text("run_id").notNull(),
    ruleId: text("rule_id").notNull(),
    algorithm: text("algorithm").notNull(),
    purpose: text("purpose").notNull(),
    classification: text("classification").notNull(),
    confidence: text("confidence").notNull(),
    evidence: text("evidence").notNull(),
    recommendation: text("recommendation").notNull(),
    filePath: text("file_path"),
    lineStart: integer("line_start"),
    lineEnd: integer("line_end"),
    firstObservedAt: text("first_observed_at").notNull(),
    lastObservedAt: text("last_observed_at").notNull(),
  },
  (t) => [
    index("findings_workspace_rule_idx").on(
      t.workspaceId,
      t.ruleId,
      t.lastObservedAt,
    ),
  ],
);
export const migrationTasks = sqliteTable(
  "migration_tasks",
  {
    id: text("id").primaryKey(),
    workspaceId: text("workspace_id").notNull(),
    assetId: text("asset_id").notNull(),
    title: text("title").notNull(),
    verdict: text("verdict").notNull(),
    target: text("target"),
    status: text("status").notNull(),
    owner: text("owner"),
    dueDate: text("due_date"),
    effort: text("effort"),
    rationale: text("rationale").notNull(),
    updatedAt: text("updated_at").notNull(),
  },
  (t) => [
    index("migration_tasks_workspace_idx").on(
      t.workspaceId,
      t.status,
      t.dueDate,
    ),
  ],
);
export const riskAssessments = sqliteTable("risk_assessments", {
  id: text("id").primaryKey(),
  workspaceId: text("workspace_id").notNull(),
  assetId: text("asset_id").notNull(),
  score: real("score"),
  confidence: text("confidence").notNull(),
  explanationJson: text("explanation_json").notNull(),
  assessedAt: text("assessed_at").notNull(),
});
