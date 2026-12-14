import { pgTable, serial, text, timestamp, jsonb, index } from "drizzle-orm/pg-core";

// Every diagnosis, URL scan and recovery plan is stored here (already PII-redacted).
export const scanHistory = pgTable(
  "scan_history",
  {
    id: serial().primaryKey(),
    type: text().notNull(), // "diagnosis" | "url" | "recovery"
    target: text().notNull(),
    category: text().notNull(),
    severity: text().notNull(),
    confidence: text().notNull().default(""),
    clientHash: text("client_hash").notNull().default(""),
    payload: jsonb().notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (t) => [index("scan_history_client_created_idx").on(t.clientHash, t.createdAt)],
);
