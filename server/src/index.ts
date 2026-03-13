import * as dotenv from 'dotenv';
import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { getDb } from './db';
import { hashPassword, verifyPassword, signToken, requireAuth, requireAdmin, AuthenticatedRequest } from './auth';

dotenv.config();

const PORT = Number(process.env.PORT || 4000);
const app = express();

app.use(helmet());

const CORS_ALLOWED_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

app.use(cors(
  CORS_ALLOWED_ORIGINS.length > 0
    ? {
        origin: function (origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void) {
          if (!origin || CORS_ALLOWED_ORIGINS.includes(origin)) {
            callback(null, true);
          } else {
            callback(new Error('Not allowed by CORS'));
          }
        }
      }
    : undefined
));

app.use(express.json({ limit: '2mb' }));

// In-memory rate limiter for auth endpoints
interface RateLimitEntry {
  windowStart: number;
  count: number;
}

const rateLimitStore = new Map<string, RateLimitEntry>();
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX_ATTEMPTS = 15;

function rateLimiter(req: Request, res: Response, next: NextFunction): void {
  const key = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  let entry = rateLimitStore.get(key);

  if (!entry || now - entry.windowStart > RATE_LIMIT_WINDOW_MS) {
    entry = { windowStart: now, count: 0 };
  }

  entry.count++;
  rateLimitStore.set(key, entry);

  if (entry.count > RATE_LIMIT_MAX_ATTEMPTS) {
    res.status(429).json({
      error: 'too_many_requests',
      retryAfterMs: RATE_LIMIT_WINDOW_MS - (now - entry.windowStart)
    });
    return;
  }
  next();
}

// Periodic cleanup of stale rate limit entries
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of rateLimitStore.entries()) {
    if (now - entry.windowStart > RATE_LIMIT_WINDOW_MS) {
      rateLimitStore.delete(key);
    }
  }
}, 5 * 60 * 1000);

app.get('/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok' });
});

function isValidEmail(value: string): boolean {
  return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value);
}

function isValidPassword(value: string): boolean {
  return value.length >= 8;
}

async function ensureAdminUser(): Promise<void> {
  const db = await getDb();
  const row = await db.get<{ count: number }>('SELECT COUNT(*) as count FROM users');
  if (row && row.count > 0) {
    return;
  }

  const email = process.env.ADMIN_EMAIL;
  const password = process.env.ADMIN_PASSWORD;
  if (!email || !password) {
    console.warn('No users found. Set ADMIN_EMAIL and ADMIN_PASSWORD to bootstrap an admin user.');
    return;
  }

  if (!isValidEmail(email) || !isValidPassword(password)) {
    console.warn('ADMIN_EMAIL or ADMIN_PASSWORD does not meet requirements.');
    return;
  }

  const passwordHash = await hashPassword(password);
  await db.run(
    'INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)',
    [email.toLowerCase(), passwordHash, 'admin', new Date().toISOString()]
  );
  console.log(`Admin user created: ${email}`);
}

// --- Auth Routes ---

app.post('/api/auth/login', rateLimiter, async (req: Request, res: Response) => {
  const { email, password } = req.body || {};
  if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'invalid_payload' });
    return;
  }

  const db = await getDb();
  const user = await db.get<{ id: number; email: string; password_hash: string; role: string }>(
    'SELECT id, email, password_hash, role FROM users WHERE email = ? LIMIT 1',
    [email.toLowerCase()]
  );

  if (!user) {
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }

  const matches = await verifyPassword(password, user.password_hash);
  if (!matches) {
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }

  const token = signToken({ id: user.id, email: user.email, role: user.role });
  res.json({ token, role: user.role, email: user.email });
});

app.post('/api/admin/users', rateLimiter, requireAuth, requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
  const { email, password, role } = req.body || {};
  if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'invalid_payload' });
    return;
  }

  const userRole = role === 'admin' ? 'admin' : 'viewer';
  if (!isValidEmail(email) || !isValidPassword(password)) {
    res.status(400).json({ error: 'invalid_email_or_password' });
    return;
  }

  const db = await getDb();
  const existing = await db.get<{ id: number }>('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
  if (existing) {
    res.status(409).json({ error: 'user_exists' });
    return;
  }

  const passwordHash = await hashPassword(password);
  const result = await db.run(
    'INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, ?)',
    [email.toLowerCase(), passwordHash, userRole, new Date().toISOString()]
  );
  res.json({ id: result.lastID, email: email.toLowerCase(), role: userRole });
});

// --- Scan Routes ---

interface ScanResultInput {
  riskLevel?: string;
  riskScore?: number;
  findings?: unknown[];
  extensionInfo?: {
    id?: string;
    displayName?: string;
    publisher?: string;
  };
}

app.post('/api/scans', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const payload = req.body || {};
  const scanResults: ScanResultInput[] = Array.isArray(payload.scanResults) ? payload.scanResults : [];

  if (!Array.isArray(scanResults) || scanResults.length === 0) {
    res.status(400).json({ error: 'missing_scan_results' });
    return;
  }

  if (scanResults.length > 5000) {
    res.status(400).json({ error: 'payload_too_large', detail: 'Maximum 5000 scan results per submission.' });
    return;
  }

  for (const result of scanResults) {
    if (!result || typeof result !== 'object') {
      res.status(400).json({ error: 'invalid_scan_result', detail: 'Each scan result must be an object.' });
      return;
    }
    if (typeof result.riskLevel === 'string' && !['safe', 'low', 'medium', 'high', 'critical'].includes(result.riskLevel)) {
      res.status(400).json({ error: 'invalid_risk_level', detail: 'riskLevel must be safe, low, medium, high, or critical.' });
      return;
    }
  }

  const riskCounts: Record<string, number> = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
  let totalFindings = 0;

  for (const result of scanResults) {
    const level = typeof result.riskLevel === 'string' ? result.riskLevel : 'safe';
    if (level in riskCounts) {
      riskCounts[level] += 1;
    }
    const findings = Array.isArray(result.findings) ? result.findings : [];
    totalFindings += findings.length;
  }

  const totalExtensions = scanResults.length;
  const source = payload.source || {};
  const createdAt = payload.generatedAt || new Date().toISOString();

  const db = await getDb();
  const result = await db.run(
    `INSERT INTO scans (
      created_at, source_machine, source_os, vscode_version, scanner_version,
      total_extensions, total_findings,
      risk_safe, risk_low, risk_medium, risk_high, risk_critical,
      raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      createdAt,
      source.machine || null,
      source.os || null,
      source.vscodeVersion || null,
      payload.scannerVersion || null,
      totalExtensions,
      totalFindings,
      riskCounts.safe,
      riskCounts.low,
      riskCounts.medium,
      riskCounts.high,
      riskCounts.critical,
      JSON.stringify(payload)
    ]
  );

  res.json({ id: result.lastID });
});

app.get('/api/scans', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const limit = Math.min(Number(req.query.limit || 20), 200);
  const db = await getDb();
  const rows = await db.all(
    `SELECT id, created_at, source_machine, source_os, vscode_version, scanner_version,
            total_extensions, total_findings, risk_high, risk_critical
     FROM scans ORDER BY created_at DESC LIMIT ?`,
    [limit]
  );
  res.json({ scans: rows });
});

app.get('/api/scans/:id', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
  const id = Number(req.params.id || 0);
  if (!id) {
    res.status(400).json({ error: 'invalid_id' });
    return;
  }

  const db = await getDb();
  const row = await db.get<{ id: number; raw_json: string }>('SELECT id, raw_json FROM scans WHERE id = ?', [id]);
  if (!row) {
    res.status(404).json({ error: 'not_found' });
    return;
  }

  res.json({ id: row.id, payload: JSON.parse(row.raw_json) });
});

// --- Overview ---

app.get('/api/overview', requireAuth, async (_req: AuthenticatedRequest, res: Response) => {
  const db = await getDb();
  const total = await db.get<{ count: number }>('SELECT COUNT(*) as count FROM scans');
  const latest = await db.get<Record<string, unknown>>(
    'SELECT * FROM scans ORDER BY created_at DESC LIMIT 1'
  );

  if (!latest) {
    res.json({ totalScans: 0, latestScan: null, topRisks: [], recentScans: [] });
    return;
  }

  const recentScans = await db.all(
    `SELECT id, created_at, total_extensions, total_findings, risk_high, risk_critical
     FROM scans ORDER BY created_at DESC LIMIT 10`
  );

  const rawJson = typeof latest.raw_json === 'string' ? latest.raw_json : '{}';
  const payload = JSON.parse(rawJson);
  const scanResults: ScanResultInput[] = Array.isArray(payload.scanResults) ? payload.scanResults : [];

  const topRisks = scanResults
    .slice()
    .sort((a, b) => (b.riskScore || 0) - (a.riskScore || 0))
    .slice(0, 8)
    .map((result) => ({
      id: result.extensionInfo?.id || 'unknown',
      displayName: result.extensionInfo?.displayName || 'Unknown',
      publisher: result.extensionInfo?.publisher || 'Unknown',
      riskScore: result.riskScore || 0,
      riskLevel: result.riskLevel || 'safe'
    }));

  res.json({
    totalScans: total?.count || 0,
    latestScan: {
      id: latest.id,
      createdAt: latest.created_at,
      totalExtensions: latest.total_extensions,
      totalFindings: latest.total_findings,
      riskDistribution: {
        safe: latest.risk_safe,
        low: latest.risk_low,
        medium: latest.risk_medium,
        high: latest.risk_high,
        critical: latest.risk_critical
      }
    },
    topRisks,
    recentScans
  });
});

// --- Start ---

async function start(): Promise<void> {
  await ensureAdminUser();
  app.listen(PORT, () => {
    console.log(`BEYLIM VSC Scanner server running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error('Failed to start server:', error);
  process.exit(1);
});
