import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { validateUrl } from '../utils/http';

describe('validateUrl', () => {
  describe('allowed hosts', () => {
    test('allows NVD API', () => {
      const result = validateUrl('https://services.nvd.nist.gov/rest/json/cves/2.0');
      assert.equal(result.hostname, 'services.nvd.nist.gov');
    });

    test('allows OSV API', () => {
      const result = validateUrl('https://api.osv.dev/v1/query');
      assert.equal(result.hostname, 'api.osv.dev');
    });

    test('allows GitHub API', () => {
      const result = validateUrl('https://api.github.com/repos/test/test');
      assert.equal(result.hostname, 'api.github.com');
    });

    test('allows VS Code Marketplace', () => {
      const result = validateUrl('https://marketplace.visualstudio.com/_apis/public/gallery');
      assert.equal(result.hostname, 'marketplace.visualstudio.com');
    });

    test('allows raw.githubusercontent.com', () => {
      const result = validateUrl('https://raw.githubusercontent.com/owner/repo/main/file.txt');
      assert.equal(result.hostname, 'raw.githubusercontent.com');
    });
  });

  describe('blocked hosts', () => {
    test('blocks arbitrary external host', () => {
      assert.throws(
        () => validateUrl('https://evil.example.com/steal'),
        /not in the allowed list/
      );
    });

    test('blocks localhost', () => {
      assert.throws(
        () => validateUrl('http://localhost:3000/api'),
        /not in the allowed list/
      );
    });

    test('blocks direct IPv4 private', () => {
      assert.throws(
        () => validateUrl('http://192.168.1.1/admin'),
        /direct IP addresses are not allowed/
      );
    });

    test('blocks direct IPv4 loopback', () => {
      assert.throws(
        () => validateUrl('http://127.0.0.1:8080/'),
        /direct IP addresses are not allowed/
      );
    });

    test('blocks direct IPv6 loopback', () => {
      assert.throws(
        () => validateUrl('http://[::1]:8080/'),
        /direct IP addresses are not allowed/
      );
    });
  });

  describe('blocked protocols', () => {
    test('blocks ftp', () => {
      assert.throws(
        () => validateUrl('ftp://services.nvd.nist.gov/file'),
        /unsupported protocol/
      );
    });

    test('blocks file (SSRF)', () => {
      assert.throws(
        () => validateUrl('file:///etc/passwd'),
        /unsupported protocol/
      );
    });

    test('blocks javascript', () => {
      assert.throws(
        () => validateUrl('javascript:alert(1)'),
        /unsupported protocol/
      );
    });
  });

  describe('malformed input', () => {
    test('throws on empty string', () => {
      assert.throws(() => validateUrl(''));
    });

    test('throws on non-URL string', () => {
      assert.throws(() => validateUrl('not a url'));
    });
  });
});
