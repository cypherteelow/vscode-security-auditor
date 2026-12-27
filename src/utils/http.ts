import * as http from 'http';
import * as https from 'https';
import * as net from 'net';
import * as dns from 'dns';
import * as zlib from 'zlib';

export interface FetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  /** Retry on 429 / 5xx / network errors. Default 1 retry. */
  retries?: number;
  maxBytes?: number;
}

export interface FetchResponse {
  ok: boolean;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  text(): Promise<string>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json(): Promise<any>;
}

/** Hosts the scanner is allowed to contact. Every outbound request is validated against this list. */
export const ALLOWED_HOSTS = new Set([
  'services.nvd.nist.gov',
  'api.osv.dev',
  'api.github.com',
  'marketplace.visualstudio.com',
  'raw.githubusercontent.com'
]);

const DEFAULT_TIMEOUT_MS = 20000;
const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;
const USER_AGENT = 'BEYLIM-VSC-Scanner/0.4 (+https://beylim.ca)';

export function isPrivateIP(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) { return true; }
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) { return true; }
    if (parts[0] === 192 && parts[1] === 168) { return true; }
    if (parts[0] === 127) { return true; }
    if (parts[0] === 0) { return true; }
    if (parts[0] === 169 && parts[1] === 254) { return true; }
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) { return true; }
    return false;
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase();
    if (normalized === '::1' || normalized === '::') { return true; }
    if (normalized.startsWith('fe80') || normalized.startsWith('fc') || normalized.startsWith('fd')) { return true; }
    if (normalized.startsWith('::ffff:')) {
      return isPrivateIP(normalized.slice(7));
    }
  }

  return false;
}

export function validateUrl(urlString: string): URL {
  const parsed = new URL(urlString);

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Blocked request: unsupported protocol "${parsed.protocol}"`);
  }

  const hostname = parsed.hostname.replace(/^\[|\]$/g, '');

  if (net.isIP(hostname)) {
    throw new Error('Blocked request: direct IP addresses are not allowed');
  }

  if (!ALLOWED_HOSTS.has(hostname.toLowerCase())) {
    throw new Error(`Blocked request: host "${hostname}" is not in the allowed list`);
  }

  return parsed;
}

type LookupCallback = (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void;

/**
 * DNS lookup that refuses private addresses. Node 20+ connects with `autoSelectFamily`, which asks
 * for every address (`all: true`) and expects an array back; older callers expect a single address.
 */
export function safeLookup(hostname: string, options: dns.LookupOptions, callback: LookupCallback): void {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) {
      callback(err, options.all ? [] : '', 4);
      return;
    }
    const blocked = addresses.find(entry => isPrivateIP(entry.address));
    if (blocked || addresses.length === 0) {
      const reason = blocked ? `resolved to private address ${blocked.address}` : 'did not resolve to an address';
      callback(new Error(`Blocked: "${hostname}" ${reason}`), options.all ? [] : '', 4);
      return;
    }
    if (options.all) {
      callback(null, addresses);
    } else {
      callback(null, addresses[0].address, addresses[0].family);
    }
  });
}

function parseRetryAfter(value: string | undefined): number | undefined {
  if (!value) { return undefined; }
  const seconds = Number(value);
  if (Number.isFinite(seconds)) {
    return Math.max(0, seconds * 1000);
  }
  const date = Date.parse(value);
  if (!Number.isNaN(date)) {
    return Math.max(0, date - Date.now());
  }
  return undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function requestOnce(parsedUrl: URL, options: FetchOptions): Promise<FetchResponse> {
  return new Promise((resolve, reject) => {
    const client = parsedUrl.protocol === 'https:' ? https : http;
    const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
    const headers: Record<string, string> = {
      'User-Agent': USER_AGENT,
      'Accept-Encoding': 'gzip, deflate',
      ...(options.headers || {})
    };

    if (options.body && !headers['Content-Length']) {
      headers['Content-Length'] = String(Buffer.byteLength(options.body));
    }

    const req = client.request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || undefined,
        path: parsedUrl.pathname + parsedUrl.search,
        method: options.method || 'GET',
        headers,
        timeout: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        lookup: safeLookup as unknown as net.LookupFunction
      },
      (res) => {
        const chunks: Buffer[] = [];
        let received = 0;
        let aborted = false;

        const encoding = String(res.headers['content-encoding'] || '').toLowerCase();
        let stream: NodeJS.ReadableStream = res;
        if (encoding === 'gzip') {
          stream = res.pipe(zlib.createGunzip());
        } else if (encoding === 'deflate') {
          stream = res.pipe(zlib.createInflate());
        }

        stream.on('data', (chunk: Buffer) => {
          received += chunk.length;
          if (received > maxBytes) {
            aborted = true;
            req.destroy(new Error(`Response exceeded ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });

        stream.on('end', () => {
          if (aborted) { return; }
          const data = Buffer.concat(chunks).toString('utf8');
          const responseHeaders: Record<string, string> = {};
          for (const [key, value] of Object.entries(res.headers)) {
            if (typeof value === 'string') {
              responseHeaders[key.toLowerCase()] = value;
            } else if (Array.isArray(value)) {
              responseHeaders[key.toLowerCase()] = value.join(', ');
            }
          }
          resolve({
            ok: res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode || 0,
            statusText: res.statusMessage || '',
            headers: responseHeaders,
            text: () => Promise.resolve(data),
            json: () => {
              try {
                return Promise.resolve(JSON.parse(data));
              } catch (error) {
                return Promise.reject(new Error(`Invalid JSON from ${parsedUrl.hostname}: ${(error as Error).message}`));
              }
            }
          });
        });

        stream.on('error', (error: Error) => {
          reject(new Error(`Response error for ${parsedUrl.hostname}: ${error.message}`));
        });
      }
    );

    req.on('error', (error: NodeJS.ErrnoException) => {
      reject(new Error(`Request to ${parsedUrl.hostname} failed: ${error.message || error.code || 'unknown error'}`));
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timeout after ${options.timeoutMs ?? DEFAULT_TIMEOUT_MS}ms for ${parsedUrl.hostname}`));
    });

    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

/**
 * Allow-listed, SSRF-guarded HTTP client with bounded response size, timeout, and retry with backoff
 * (honours Retry-After on 429/503).
 */
export async function nodeFetch(urlString: string, options: FetchOptions = {}): Promise<FetchResponse> {
  const parsedUrl = validateUrl(urlString);
  const retries = options.retries ?? 1;
  let attempt = 0;
  let lastError: Error | undefined;

  while (attempt <= retries) {
    try {
      const response = await requestOnce(parsedUrl, options);
      const retryable = response.status === 429 || response.status === 503 || response.status === 502;
      if (!retryable || attempt === retries) {
        return response;
      }
      const retryAfter = parseRetryAfter(response.headers['retry-after']);
      await sleep(Math.min(retryAfter ?? (1000 * Math.pow(2, attempt)), 15000));
    } catch (error) {
      lastError = error as Error;
      if (/Blocked/.test(lastError.message) || attempt === retries) {
        throw lastError;
      }
      await sleep(Math.min(750 * Math.pow(2, attempt), 8000));
    }
    attempt += 1;
  }

  throw lastError ?? new Error('Request failed');
}
