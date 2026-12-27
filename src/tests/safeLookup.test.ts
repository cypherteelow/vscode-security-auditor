import { afterEach, describe, mock, test } from 'node:test';
import assert from 'node:assert/strict';
import * as dns from 'dns';
import { safeLookup } from '../utils/http';

const PUBLIC: dns.LookupAddress[] = [{ address: '93.184.216.34', family: 4 }, { address: '2606:2800:220:1::1', family: 6 }];

function stubDns(addresses: dns.LookupAddress[]): void {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  mock.method(require('dns'), 'lookup', (_host: string, _options: unknown, cb: (err: null, result: dns.LookupAddress[]) => void) => cb(null, addresses));
}

function lookup(options: dns.LookupOptions): Promise<{ address: unknown; family?: number }> {
  return new Promise((resolve, reject) => {
    safeLookup('api.osv.dev', options, (err, address, family) => (err ? reject(err) : resolve({ address, family })));
  });
}

describe('safeLookup', () => {
  afterEach(() => mock.restoreAll());

  test('returns every address when all is requested (Node 20+ autoSelectFamily)', async () => {
    stubDns(PUBLIC);
    assert.deepEqual((await lookup({ all: true })).address, PUBLIC);
  });

  test('returns a single address otherwise', async () => {
    stubDns(PUBLIC);
    assert.deepEqual(await lookup({}), { address: '93.184.216.34', family: 4 });
  });

  test('blocks when any resolved address is private', async () => {
    stubDns([PUBLIC[0], { address: '10.0.0.5', family: 4 }]);
    await assert.rejects(lookup({ all: true }), /private address 10\.0\.0\.5/);
    await assert.rejects(lookup({}), /private address/);
  });

  test('blocks an empty answer', async () => {
    stubDns([]);
    await assert.rejects(lookup({ all: true }), /did not resolve/);
  });
});
