import * as http from 'http';
import * as https from 'https';
import * as url from 'url';
import * as net from 'net';
import * as dns from 'dns';

export interface FetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

export interface FetchResponse {
  ok: boolean;
  status: number;
  statusText: string;
  text(): Promise<string>;
  json(): Promise<any>;
}

// Hosts the scanner is allowed to contact
const ALLOWED_HOSTS = new Set([
  'services.nvd.nist.gov',
  'api.osv.dev',
  'api.github.com',
  'marketplace.visualstudio.com',
  'raw.githubusercontent.com'
]);

function isPrivateIP(ip: string): boolean {
  // IPv4 private/reserved ranges
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10) { return true; }
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) { return true; }
    if (parts[0] === 192 && parts[1] === 168) { return true; }
    if (parts[0] === 127) { return true; }
    if (parts[0] === 0) { return true; }
    if (parts[0] === 169 && parts[1] === 254) { return true; }
    return false;
  }
  // IPv6 loopback and link-local
  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase();
    if (normalized === '::1' || normalized.startsWith('fe80') || normalized.startsWith('fc') || normalized.startsWith('fd')) {
      return true;
    }
  }
  return false;
}

export function validateUrl(urlString: string): url.UrlWithStringQuery {
  const parsedUrl = url.parse(urlString);

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error(`Blocked request: unsupported protocol "${parsedUrl.protocol}"`);
  }

  const hostname = parsedUrl.hostname || '';

  // Block requests to IPs directly (must use hostnames)
  if (net.isIP(hostname)) {
    throw new Error(`Blocked request: direct IP addresses are not allowed`);
  }

  // Validate against allowed hosts
  if (!ALLOWED_HOSTS.has(hostname.toLowerCase())) {
    throw new Error(`Blocked request: host "${hostname}" is not in the allowed list`);
  }

  return parsedUrl;
}

export function nodeFetch(urlString: string, options: FetchOptions = {}): Promise<FetchResponse> {
  return new Promise((resolve, reject) => {
    try {
      const parsedUrl = validateUrl(urlString);

      const isHttps = parsedUrl.protocol === 'https:';
      const client = isHttps ? https : http;

      const requestOptions: http.RequestOptions = {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port,
        path: parsedUrl.path,
        method: options.method || 'GET',
        headers: options.headers || {},
        timeout: 30000,
        // DNS-level SSRF protection: reject if hostname resolves to private IP
        lookup: (hostname, _lookupOptions, callback) => {
          dns.lookup(hostname, { family: 4 }, (err, address, family) => {
            if (err) {
              callback(err, '', 4);
              return;
            }
            if (isPrivateIP(address)) {
              callback(new Error(`Blocked: "${hostname}" resolved to private IP ${address}`), '', family);
              return;
            }
            callback(null, address, family);
          });
        }
      };

      const req = client.request(requestOptions, (res) => {
        let data = '';

        res.on('data', (chunk) => {
          data += chunk;
        });

        res.on('end', () => {
          const response: FetchResponse = {
            ok: res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode || 0,
            statusText: res.statusMessage || '',
            text: () => Promise.resolve(data),
            json: () => Promise.resolve(JSON.parse(data))
          };
          resolve(response);
        });

        res.on('error', (error) => {
          reject(new Error(`Response error for ${urlString}: ${error.message}`));
        });
      });

      req.on('error', (error: any) => {
        const errorMsg = error.code === 'ECONNREFUSED'
          ? `Cannot connect to server at ${parsedUrl.hostname}:${parsedUrl.port}. Is the server running?`
          : `Request failed: ${error.message || error.code || 'Unknown error'}`;
        reject(new Error(errorMsg));
      });

      req.on('timeout', () => {
        req.destroy();
        reject(new Error(`Request timeout after 30 seconds for ${urlString}`));
      });

      if (options.body) {
        req.write(options.body);
      }

      req.end();
    } catch (error: any) {
      reject(new Error(`Failed to create request: ${error.message || String(error)}`));
    }
  });
}
