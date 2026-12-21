import {
  pgTable,
  serial,
  integer,
  bigint,
  varchar,
  real,
  index,
} from "drizzle-orm/pg-core";

import { analysesTable } from "./analyses.schema.js";

export const sectionsTable = pgTable(
  "sections",
  {
    id: serial("id").primaryKey(),

    analysisId: integer("analysis_id")
      .references(() => analysesTable.id, {
        onDelete: "cascade",
      })
      .notNull(),

    name: varchar("name", {
      length: 100,
    }).notNull(),

    // PE section sizes are unsigned 32-bit values; bigint prevents int32 overflow on crafted headers
    virtualSize: bigint("virtual_size", { mode: "number" }),

    rawSize: bigint("raw_size", { mode: "number" }),

    entropy: real("entropy"),

    characteristics: varchar("characteristics", {
      length: 500,
    }),
  },
  (table) => [
    index("sections_analysis_id_idx").on(table.analysisId),
  ]
);
