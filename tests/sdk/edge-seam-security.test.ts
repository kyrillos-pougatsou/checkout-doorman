import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { deriveProxyToken } from '../../packages/adapters/src/shared.ts';
import { resolveClientNetwork } from '../../packages/core/src/server/edge-headers.ts';

describe('Edge <-> Core <-> Proxy signature and static token security seam', () => {
  const site = {
    publicSiteKey: 'dm_pk_live_testsite01',
    workerSigningSecret: 'whsec_test_signing_secret_0123456789abcdef',
  };

  it('rejects a forged X-Doorman-Proxy-Sig behind a trusted Go Edge and falls back to X-Doorman-Socket-IP', () => {
    const net = resolveClientNetwork(
      {
        headers: {
          'x-doorman-socket-ip': '203.0.113.55',
          'x-doorman-client-ip': '198.51.100.99',
          'x-doorman-timestamp': '1700000000',
          'x-doorman-proxy-sig': '0'.repeat(64),
          'x-doorman-ja4': 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb',
        },
        ip: undefined,
        viaUnixSocket: true,
      },
      site,
      { trustUnixSocket: true },
      1700000005_000,
    );

    assert.equal(net.proxySig, 'invalid');
    assert.equal(net.ip, '203.0.113.55');
    assert.equal(net.ipSource, 'edge');
    assert.equal(net.socketIp, '203.0.113.55');
  });

  it('accepts a valid Nginx/Caddy X-Doorman-Proxy-Token and rejects a wrong token behind Go Edge', async () => {
    const validToken = await deriveProxyToken(site.workerSigningSecret, site.publicSiteKey);

    const accepted = resolveClientNetwork(
      {
        headers: {
          'x-doorman-socket-ip': '203.0.113.10',
          'x-doorman-client-ip': '198.51.100.42',
          'x-doorman-proxy-token': validToken,
          'x-doorman-ja4': 't13d1516h2_proxyja40000_proxyja40000',
        },
        ip: undefined,
        viaUnixSocket: true,
      },
      site,
      { trustUnixSocket: true },
    );

    assert.equal(accepted.proxySig, 'valid');
    assert.equal(accepted.ip, '198.51.100.42');
    assert.equal(accepted.ipSource, 'signed_proxy');
    assert.equal(accepted.ja4, null);
    assert.equal(accepted.socketIp, '203.0.113.10');

    const rejected = resolveClientNetwork(
      {
        headers: {
          'x-doorman-socket-ip': '203.0.113.10',
          'x-doorman-client-ip': '198.51.100.42',
          'x-doorman-proxy-token': 'f'.repeat(64),
        },
        ip: undefined,
        viaUnixSocket: true,
      },
      site,
      { trustUnixSocket: true },
    );

    assert.equal(rejected.proxySig, 'invalid');
    assert.equal(rejected.ip, '203.0.113.10');
    assert.equal(rejected.ipSource, 'edge');
  });
});
