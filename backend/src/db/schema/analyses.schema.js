import {
  pgTable,
  serial,
  integer,
  varchar,
  timestamp,
  boolean,
  real,
  text,
  jsonb,
  index,
} from "drizzle-orm/pg-core";

import { usersTable } from "./users.schema.js";

export const analysesTable = pgTable(
  "analyses",
  {
    id: serial("id").primaryKey(),

    userId: integer("user_id")
      .references(() => usersTable.id, {
        onDelete: "cascade",
      })
      .notNull(),

    filename: varchar("filename", {
      length: 500,
    }).notNull(),

    originalFilename: varchar("original_filename", {
      length: 500,
    }).notNull(),

    filePath: text("file_path").notNull(),

    fileSize: integer("file_size").notNull(),

    md5: varchar("md5", {
      length: 255,
    }).notNull(),

    sha1: varchar("sha1", {
      length: 255,
    }).notNull(),

    sha256: varchar("sha256", {
      length: 255,
    }).notNull(),

    compileTime: timestamp("compile_time"),

    entryPoint: varchar("entry_point", {
      length: 255,
    }),

    imageBase: varchar("image_base", {
      length: 255,
    }),

    subsystem: varchar("subsystem", {
      length: 255,
    }),

    machineType: varchar("machine_type", {
      length: 255,
    }),

    numberOfSections: integer("number_of_sections"),

    entropy: real("entropy"),

    isPacked: boolean("is_packed").default(false),

    isSuspicious: boolean("is_suspicious").default(false),

    suspiciousScore: integer("suspicious_score").default(0),

    // Classification & local feature attribution fields (currently heuristic-v1)
    malwareFamily: varchar("malware_family", {
      length: 100,
    }).default("Benign"),

    confidence: real("confidence").default(0),

    familyProbabilities: jsonb("family_probabilities"),

    shapExplanation: jsonb("shap_explanation"),

    featureVector: jsonb("feature_vector"),

    // Phase 1 provenance / cache metadata
    fromCache: boolean("from_cache").default(false).notNull(),

    parserVersion: varchar("parser_version", {
      length: 32,
    })
      .default("1.0.0")
      .notNull(),

    inferenceEngine: varchar("inference_engine", {
      length: 64,
    })
      .default("heuristic-v1")
      .notNull(),

    analysisStatus: varchar("analysis_status", {
      length: 50,
    }).default("completed"),

    createdAt: timestamp("created_at")
      .defaultNow()
      .notNull(),
  },
  (table) => [
    index("analyses_sha256_idx").on(table.sha256),
    index("analyses_user_created_idx").on(table.userId, table.createdAt),
  ]
);
