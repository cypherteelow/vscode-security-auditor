import * as http from 'http';
import * as https from 'https';
import * as url from 'url';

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

export function nodeFetch(urlString: string, options: FetchOptions = {}): Promise<FetchResponse> {
  return new Promise((resolve, reject) => {
    try {
      const normalizedUrl = urlString.replace(/localhost/gi, '127.0.0.1');
      const parsedUrl = url.parse(normalizedUrl);

      const isHttps = parsedUrl.protocol === 'https:';
      const client = isHttps ? https : http;

      const requestOptions: http.RequestOptions = {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port,
        path: parsedUrl.path,
        method: options.method || 'GET',
        headers: options.headers || {},
        timeout: 30000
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
