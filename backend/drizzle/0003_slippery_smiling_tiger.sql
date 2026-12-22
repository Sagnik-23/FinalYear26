ALTER TABLE "analyses" ALTER COLUMN "confidence" SET DEFAULT 0;--> statement-breakpoint
ALTER TABLE "sections" ALTER COLUMN "virtual_size" SET DATA TYPE bigint;--> statement-breakpoint
ALTER TABLE "sections" ALTER COLUMN "raw_size" SET DATA TYPE bigint;--> statement-breakpoint
ALTER TABLE "analyses" ADD COLUMN "from_cache" boolean DEFAULT false NOT NULL;--> statement-breakpoint
ALTER TABLE "analyses" ADD COLUMN "parser_version" varchar(32) DEFAULT '1.0.0' NOT NULL;--> statement-breakpoint
ALTER TABLE "analyses" ADD COLUMN "inference_engine" varchar(64) DEFAULT 'heuristic-v1' NOT NULL;--> statement-breakpoint
CREATE INDEX "analyses_sha256_idx" ON "analyses" USING btree ("sha256");--> statement-breakpoint
CREATE INDEX "analyses_user_created_idx" ON "analyses" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX "imports_analysis_id_idx" ON "imports" USING btree ("analysis_id");--> statement-breakpoint
CREATE INDEX "sections_analysis_id_idx" ON "sections" USING btree ("analysis_id");--> statement-breakpoint
CREATE INDEX "suspicious_indicators_analysis_id_idx" ON "suspicious_indicators" USING btree ("analysis_id");