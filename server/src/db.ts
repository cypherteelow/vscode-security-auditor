import * as fs from 'fs';
import * as path from 'path';
import { open, Database } from 'sqlite';
import sqlite3 from 'sqlite3';

let db: Database | undefined;

export async function getDb(): Promise<Database> {
  if (db) {
    return db;
  }

  const dbPath = process.env.DB_PATH || path.join(process.cwd(), 'data', 'security-auditor.db');
  const dbDir = path.dirname(dbPath);

  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  db = await open({
    filename: dbPath,
    driver: sqlite3.Database
  });

  await db.exec('PRAGMA foreign_keys = ON;');
  await migrate(db);
  return db;
}

interface Migration {
  version: number;
  sql: string;
}

async function migrate(database: Database): Promise<void> {
  await database.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = await database.all<{ version: number }[]>(
    'SELECT version FROM schema_migrations ORDER BY version'
  );
  const appliedSet = new Set(applied.map(r => r.version));

  const migrations: Migration[] = [
    {
      version: 1,
      sql: `
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          created_at TEXT NOT NULL,
          source_machine TEXT,
          source_os TEXT,
          vscode_version TEXT,
          scanner_version TEXT,
          total_extensions INTEGER NOT NULL,
          total_findings INTEGER NOT NULL,
          risk_safe INTEGER NOT NULL,
          risk_low INTEGER NOT NULL,
          risk_medium INTEGER NOT NULL,
          risk_high INTEGER NOT NULL,
          risk_critical INTEGER NOT NULL,
          raw_json TEXT NOT NULL
        );
      `
    }
  ];

  for (const migration of migrations) {
    if (!appliedSet.has(migration.version)) {
      await database.exec(migration.sql);
      await database.run(
        'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)',
        [migration.version, new Date().toISOString()]
      );
      console.log(`Applied migration v${migration.version}`);
    }
  }
}
