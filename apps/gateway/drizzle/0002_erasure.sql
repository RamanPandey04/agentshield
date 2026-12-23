ALTER TYPE "public"."event_kind" ADD VALUE 'erasure';--> statement-breakpoint
ALTER TABLE "events" ADD COLUMN "erasure" jsonb;
