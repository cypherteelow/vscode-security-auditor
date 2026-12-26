import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCvssVector, cvssSeverityFromScore } from '../utils/cvss';

describe('parseCvssVector', () => {
  test('full network RCE vector scores 9.8 critical', () => {
    const result = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
    assert.equal(result?.score, 9.8);
    assert.equal(result?.severity, 'critical');
    assert.equal(result?.version, '3.1');
  });

  test('low-privilege partial impact vector scores 5.4 medium', () => {
    const result = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N');
    assert.equal(result?.score, 5.4);
    assert.equal(result?.severity, 'medium');
  });

  test('scope-changed XSS vector scores 6.1 medium', () => {
    const result = parseCvssVector('CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N');
    assert.equal(result?.score, 6.1);
    assert.equal(result?.version, '3.0');
  });

  test('ReDoS style vector scores 7.5 high', () => {
    const result = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H');
    assert.equal(result?.score, 7.5);
    assert.equal(result?.severity, 'high');
  });

  test('no impact scores 0 none', () => {
    const result = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
    assert.equal(result?.score, 0);
    assert.equal(result?.severity, 'none');
  });

  test('unsupported or malformed vectors return undefined', () => {
    assert.equal(parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), undefined);
    assert.equal(parseCvssVector('not a vector'), undefined);
    assert.equal(parseCvssVector(undefined), undefined);
  });
});

describe('cvssSeverityFromScore', () => {
  test('maps FIRST qualitative bands', () => {
    assert.equal(cvssSeverityFromScore(0), 'none');
    assert.equal(cvssSeverityFromScore(3.9), 'low');
    assert.equal(cvssSeverityFromScore(4), 'medium');
    assert.equal(cvssSeverityFromScore(6.9), 'medium');
    assert.equal(cvssSeverityFromScore(7), 'high');
    assert.equal(cvssSeverityFromScore(9), 'critical');
  });
});
