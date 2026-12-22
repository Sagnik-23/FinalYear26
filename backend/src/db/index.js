import { drizzle } from "drizzle-orm/neon-http";
import { neon } from "@neondatabase/serverless";
import { env } from "../config/env.js";

if (!env.databaseUrl) {
  throw new Error("DATABASE_URL environment variable is required to initialize the database.");
}

const sql = neon(env.databaseUrl);

export const db = drizzle(sql);
