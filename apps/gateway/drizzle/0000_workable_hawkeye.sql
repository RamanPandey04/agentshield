CREATE TYPE "public"."approval_status" AS ENUM('pending', 'approved', 'rejected', 'consumed', 'expired');--> statement-breakpoint
CREATE TYPE "public"."event_decision" AS ENUM('allow', 'redact', 'block', 'require_approval');--> statement-breakpoint
CREATE TYPE "public"."event_kind" AS ENUM('tool_call', 'tool_result');--> statement-breakpoint
CREATE TABLE "approvals" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"agent_id" text NOT NULL,
	"session_id" text NOT NULL,
	"tool_name" text NOT NULL,
	"args_redacted" jsonb NOT NULL,
	"args_hash" text NOT NULL,
	"status" "approval_status" DEFAULT 'pending' NOT NULL,
	"reviewer" text,
	"decided_at" timestamp with time zone,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"agent_id" text NOT NULL,
	"session_id" text NOT NULL,
	"kind" "event_kind" NOT NULL,
	"tool_name" text NOT NULL,
	"decision" "event_decision" NOT NULL,
	"score" real NOT NULL,
	"rule_ids" text[] NOT NULL,
	"reasons" jsonb NOT NULL,
	"findings" jsonb NOT NULL,
	"latency_ms" real NOT NULL,
	"approval_id" uuid
);
--> statement-breakpoint
CREATE INDEX "events_created_at_id_idx" ON "events" USING btree ("created_at" DESC NULLS LAST,"id");--> statement-breakpoint
CREATE INDEX "events_agent_created_at_idx" ON "events" USING btree ("agent_id","created_at" DESC NULLS LAST);--> statement-breakpoint
CREATE INDEX "events_decision_created_at_idx" ON "events" USING btree ("decision","created_at" DESC NULLS LAST);