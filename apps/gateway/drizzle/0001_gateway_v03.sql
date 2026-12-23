ALTER TYPE "public"."event_kind" ADD VALUE 'input';--> statement-breakpoint
ALTER TYPE "public"."event_kind" ADD VALUE 'output';--> statement-breakpoint
ALTER TYPE "public"."event_kind" ADD VALUE 'memory';--> statement-breakpoint
CREATE TYPE "public"."kill_switch_scope" AS ENUM('global', 'agent', 'session', 'tool');--> statement-breakpoint
ALTER TABLE "events" ADD COLUMN "seq" integer;--> statement-breakpoint
ALTER TABLE "events" ADD COLUMN "prev_hash" text;--> statement-breakpoint
ALTER TABLE "events" ADD COLUMN "hash" text;--> statement-breakpoint
CREATE UNIQUE INDEX "events_seq_idx" ON "events" USING btree ("seq");--> statement-breakpoint
CREATE TABLE "event_chain_head" (
	"id" text PRIMARY KEY NOT NULL,
	"seq" integer NOT NULL,
	"hash" text NOT NULL
);--> statement-breakpoint
INSERT INTO "event_chain_head" ("id", "seq", "hash") VALUES ('events', 0, '0000000000000000000000000000000000000000000000000000000000000000');--> statement-breakpoint
CREATE TABLE "kill_switches" (
	"id" text PRIMARY KEY NOT NULL,
	"scope" "kill_switch_scope" NOT NULL,
	"agent_id" text,
	"session_id" text,
	"tool_name" text,
	"reason" text NOT NULL,
	"actor" text NOT NULL,
	"expires_at" timestamp with time zone
);
