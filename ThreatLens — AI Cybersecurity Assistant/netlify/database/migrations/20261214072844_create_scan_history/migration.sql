CREATE TABLE "scan_history" (
	"id" serial PRIMARY KEY,
	"type" text NOT NULL,
	"target" text NOT NULL,
	"category" text NOT NULL,
	"severity" text NOT NULL,
	"confidence" text DEFAULT '' NOT NULL,
	"client_hash" text DEFAULT '' NOT NULL,
	"payload" jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "scan_history_client_created_idx" ON "scan_history" ("client_hash","created_at");