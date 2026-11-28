'use strict';

const assert = require('assert');

const {
  utils: {
    attachCertificate,
    CERT_SERVER_HOST_KEY,
    CERT_TYPES,
    parseKey,
  },
} = require('../lib/index.js');
const { generateKeyPairSync } = require('../lib/keygen.js');

const {
  fixtureKey,
  mustCall,
  mustNotCall,
  setup,
} = require('./common.js');
const {
  createMockAgentServer,
  generateMockSKKey,
  signOpenSSHCert,
} = require('./common-cert.js');

const debug = false;

const userCA = parseKey(generateKeyPairSync('ed25519').private);
const hostCA = parseKey(generateKeyPairSync('ecdsa', { bits: 256 }).private);
const wrongCA = parseKey(generateKeyPairSync('ed25519').private);
const serverHostKey = fixtureKey('ssh_host_rsa_key').raw;

function verifyUserCertOnServer(ctx, expectedPrincipal, trustedCA) {
  const certKey = parseKey(ctx.key.data);
  assert(!(certKey instanceof Error), `parseKey failed: ${certKey}`);
  assert.strictEqual(certKey.isCertificate(), true);
  assert.strictEqual(certKey.verifyCertificate(trustedCA), true);
  const info = certKey.getCertificateInfo();
  assert.strictEqual(info.certType, CERT_TYPES.USER);
  assert(info.validPrincipals.includes(expectedPrincipal));
  if (ctx.signature) {
    assert.strictEqual(
      certKey.verify(ctx.blob, ctx.signature, ctx.hashAlgo),
      true,
      `Signature verification failed for ${ctx.key.algo}`
    );
  }
}

// 1. Direct privateKey + certificate userauth across RSA, ECDSA, Ed25519
[
  {
    desc: 'RSA user cert (rsa-sha2-256-cert-v01@openssh.com)',
    priv: generateKeyPairSync('rsa', { bits: 2048 }).private,
    expectedAlgo: 'ssh-rsa-cert-v01@openssh.com',
    expectedHash: 'sha256',
  },
  {
    desc: 'ECDSA-P256 user cert',
    priv: generateKeyPairSync('ecdsa', { bits: 256 }).private,
    expectedAlgo: 'ecdsa-sha2-nistp256-cert-v01@openssh.com',
    expectedHash: undefined,
  },
  {
    desc: 'ECDSA-P384 user cert',
    priv: generateKeyPairSync('ecdsa', { bits: 384 }).private,
    expectedAlgo: 'ecdsa-sha2-nistp384-cert-v01@openssh.com',
    expectedHash: undefined,
  },
  {
    desc: 'ECDSA-P521 user cert',
    priv: generateKeyPairSync('ecdsa', { bits: 521 }).private,
    expectedAlgo: 'ecdsa-sha2-nistp521-cert-v01@openssh.com',
    expectedHash: undefined,
  },
  {
    desc: 'Ed25519 user cert',
    priv: generateKeyPairSync('ed25519').private,
    expectedAlgo: 'ssh-ed25519-cert-v01@openssh.com',
    expectedHash: undefined,
  },
].forEach((tc) => {
  const username = 'CertUser';
  const cert = signOpenSSHCert(tc.priv, userCA, {
    certType: CERT_TYPES.USER,
    keyId: tc.desc,
    validPrincipals: [username],
  });

  const { server } = setup(tc.desc, {
    client: {
      username,
      privateKey: tc.priv,
      certificate: cert.openssh,
    },
    server: { hostKeys: [serverHostKey] },
    debug,
  });

  server.on('connection', mustCall((conn) => {
    let attempt = 0;
    conn.on('authentication', mustCall((ctx) => {
      switch (++attempt) {
        case 1:
          assert.strictEqual(ctx.method, 'none');
          return ctx.reject();
        case 2:
          assert.strictEqual(ctx.method, 'publickey');
          assert.strictEqual(ctx.signature, undefined);
          break;
        case 3:
          assert.strictEqual(ctx.method, 'publickey');
          assert(Buffer.isBuffer(ctx.signature));
          assert.strictEqual(ctx.hashAlgo, tc.expectedHash);
          break;
      }
      assert.strictEqual(ctx.key.algo, tc.expectedAlgo);
      verifyUserCertOnServer(ctx, username, userCA);
      ctx.accept();
    }, 3)).on('ready', mustCall(() => {
      conn.end();
    }));
  }));
});

// 2. authHandler with certificate for both publickey and hostbased
{
  const username = 'HandlerUser';
  const priv = generateKeyPairSync('ed25519').private;
  const userCert = signOpenSSHCert(priv, userCA, {
    certType: CERT_TYPES.USER,
    keyId: 'handler-user-cert',
    validPrincipals: [username],
  });

  const { server } = setup('authHandler publickey with certificate', {
    client: {
      username,
      authHandler: mustCall((methodsLeft, partialSuccess, cb) => {
        cb({
          type: 'publickey',
          username,
          key: priv,
          certificate: userCert.openssh,
        });
      }, 1),
    },
    server: { hostKeys: [serverHostKey] },
    debug,
  });

  server.on('connection', mustCall((conn) => {
    conn.on('authentication', mustCall((ctx) => {
      assert.strictEqual(ctx.method, 'publickey');
      verifyUserCertOnServer(ctx, username, userCA);
      ctx.accept();
    }, 2)).on('ready', mustCall(() => {
      conn.end();
    }));
  }));
}

{
  const username = 'HostbasedUser';
  const localHostname = 'client.corp.example.com.';
  const localUsername = 'localuser';
  const priv = generateKeyPairSync('rsa', { bits: 2048 }).private;
  const hostCert = signOpenSSHCert(priv, hostCA, {
    certType: CERT_TYPES.HOST,
    keyId: 'client-host-cert',
    validPrincipals: ['client.corp.example.com'],
  });

  const { server } = setup('Hostbased auth with certificate', {
    client: {
      username,
      privateKey: priv,
      certificate: hostCert.openssh,
      localHostname,
      localUsername,
      authHandler: ['hostbased'],
    },
    server: { hostKeys: [serverHostKey] },
    debug,
  });

  server.on('connection', mustCall((conn) => {
    conn.on('authentication', mustCall((ctx) => {
      assert.strictEqual(ctx.method, 'hostbased');
      assert.strictEqual(ctx.key.algo, 'ssh-rsa-cert-v01@openssh.com');
      assert.strictEqual(ctx.hashAlgo, 'sha256');
      assert.strictEqual(ctx.localHostname, localHostname);
      assert.strictEqual(ctx.localUsername, localUsername);
      const parsed = parseKey(ctx.key.data);
      assert.strictEqual(parsed.verifyCertificate(hostCA), true);
      assert.strictEqual(
        parsed.verify(ctx.blob, ctx.signature, ctx.hashAlgo),
        true
      );
      ctx.accept();
    }, 1)).on('ready', mustCall(() => {
      conn.end();
    }));
  }));
}

// 3. Simulated FIDO2/U2F security-key & certificate agent over Unix socket
// (Pure software mock authenticator: zero hardware touch!)
{
  const username = 'FidoCertUser';
  const skEcdsaPlain = generateMockSKKey('ecdsa', {
    application: 'ssh:plain-ecdsa',
  });
  const skEdPlain = generateMockSKKey('ed25519', {
    application: 'ssh:plain-ed25519',
  });
  const skEcdsaCertKey = generateMockSKKey('ecdsa', {
    application: 'ssh:sora-fido',
  });
  const skEdCertKey = generateMockSKKey('ed25519', {
    application: 'ssh:sora-ed25519',
  });
  const rsaAgentPriv = parseKey(
    generateKeyPairSync('rsa', { bits: 2048 }).private
  );

  const skEcdsaCert = signOpenSSHCert(skEcdsaCertKey.pubSSHText, userCA, {
    certType: CERT_TYPES.USER,
    keyId: 'sk-ecdsa-cert',
    validPrincipals: [username],
  });
  const skEdCert = signOpenSSHCert(skEdCertKey.pubSSHText, userCA, {
    certType: CERT_TYPES.USER,
    keyId: 'sk-ed25519-cert',
    validPrincipals: [username],
  });
  const rsaAgentCert = signOpenSSHCert(rsaAgentPriv, userCA, {
    certType: CERT_TYPES.USER,
    keyId: 'rsa-agent-cert',
    validPrincipals: [username],
  });

  const agentCases = [
    {
      desc: 'Socket agent: sk-ecdsa-sha2-nistp256@openssh.com (plain)',
      entry: {
        pubKey: skEcdsaPlain.pubSSHText,
        sign: (data) => skEcdsaPlain.signSK(data, 0x01, 10),
      },
      expectedAlgo: 'sk-ecdsa-sha2-nistp256@openssh.com',
      isCert: false,
    },
    {
      desc: 'Socket agent: sk-ssh-ed25519@openssh.com (plain)',
      entry: {
        pubKey: skEdPlain.pubSSHText,
        sign: (data) => skEdPlain.signSK(data, 0x01, 11),
      },
      expectedAlgo: 'sk-ssh-ed25519@openssh.com',
      isCert: false,
    },
    {
      desc: 'Socket agent: sk-ecdsa-sha2-nistp256-cert-v01@openssh.com',
      entry: {
        pubKey: skEcdsaCert.openssh,
        sign: (data) => skEcdsaCertKey.signSK(data, 0x01, 12),
      },
      expectedAlgo: 'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com',
      isCert: true,
    },
    {
      desc: 'Socket agent: sk-ssh-ed25519-cert-v01@openssh.com',
      entry: {
        pubKey: skEdCert.openssh,
        sign: (data) => skEdCertKey.signSK(data, 0x01, 13),
      },
      expectedAlgo: 'sk-ssh-ed25519-cert-v01@openssh.com',
      isCert: true,
    },
    {
      desc: 'Socket agent: ssh-rsa-cert-v01@openssh.com (RSA-SHA2)',
      entry: {
        pubKey: rsaAgentCert.openssh,
        sign: (data, options) => {
          assert.strictEqual(options.hash, 'sha256');
          return rsaAgentPriv.sign(data, options.hash);
        },
      },
      expectedAlgo: 'ssh-rsa-cert-v01@openssh.com',
      isCert: true,
    },
  ];

  for (const tc of agentCases) {
    createMockAgentServer([tc.entry], mustCall((err, mockAgent) => {
      assert.ifError(err);

      const { client, server } = setup(tc.desc, {
        client: {
          username,
          agent: mockAgent.sockPath,
        },
        server: { hostKeys: [serverHostKey] },
        debug,
      });

      client.on('close', mustCall(() => {
        mockAgent.close();
      }));

      server.on('connection', mustCall((conn) => {
        let attempt = 0;
        conn.on('authentication', mustCall((ctx) => {
          if (++attempt === 1) {
            assert.strictEqual(ctx.method, 'none');
            return ctx.reject();
          }
          assert.strictEqual(ctx.method, 'publickey');
          assert.strictEqual(ctx.key.algo, tc.expectedAlgo);
          if (tc.isCert) {
            verifyUserCertOnServer(ctx, username, userCA);
          } else {
            const parsed = parseKey(ctx.key.data);
            assert(!(parsed instanceof Error));
            if (ctx.signature) {
              assert.strictEqual(
                parsed.verify(ctx.blob, ctx.signature, ctx.hashAlgo),
                true
              );
            }
          }
          ctx.accept();
        }, 3)).on('ready', mustCall(() => {
          conn.end();
        }));
      }));
    }));
  }
}

// 4. Host Certificate KEX (@cert-authority verification in hostVerifier)
[
  {
    desc: 'Host Certificate KEX (RSA rsa-sha2-512-cert-v01@openssh.com)',
    hostPriv: generateKeyPairSync('rsa', { bits: 2048 }).private,
    expectedNegotiated: 'rsa-sha2-512-cert-v01@openssh.com',
    useAttachHelper: false,
  },
  {
    desc: 'Host Certificate KEX (Ed25519 ssh-ed25519-cert-v01@openssh.com)',
    hostPriv: generateKeyPairSync('ed25519').private,
    expectedNegotiated: 'ssh-ed25519-cert-v01@openssh.com',
    useAttachHelper: true,
  },
].forEach((tc) => {
  const username = 'HostCertClient';
  const clientPriv = generateKeyPairSync('ed25519').private;
  const hostCert = signOpenSSHCert(tc.hostPriv, hostCA, {
    certType: CERT_TYPES.HOST,
    keyId: 'sora-host-cert',
    validPrincipals: ['sora.c.googlers.com', '*.c.googlers.com'],
  });

  const serverHostKeyEntry = (tc.useAttachHelper
    ? attachCertificate(tc.hostPriv, hostCert.openssh)
    : { key: tc.hostPriv, certificate: hostCert.openssh });

  let verifiedHostCert = false;
  const { client, server } = setup(tc.desc, {
    client: {
      username,
      privateKey: clientPriv,
      algorithms: {
        serverHostKey: CERT_SERVER_HOST_KEY,
      },
      hostVerifier: mustCall((rawKey) => {
        const parsed = parseKey(rawKey);
        assert(!(parsed instanceof Error));
        assert.strictEqual(parsed.isCertificate(), true);
        assert.strictEqual(parsed.verifyCertificate(hostCA), true);
        const info = parsed.getCertificateInfo();
        assert.strictEqual(info.certType, CERT_TYPES.HOST);
        assert(info.validPrincipals.includes('sora.c.googlers.com'));
        verifiedHostCert = true;
        return true;
      }),
    },
    server: {
      hostKeys: [serverHostKeyEntry],
    },
    debug,
  });

  client.on('handshake', mustCall((negotiated) => {
    assert.strictEqual(negotiated.serverHostKey, tc.expectedNegotiated);
  }));

  server.on('connection', mustCall((conn) => {
    conn.on('authentication', (ctx) => ctx.accept())
        .on('ready', mustCall(() => {
          assert.strictEqual(verifiedHostCert, true);
          conn.end();
        }));
  }));
});

// 5. Negative Host Certificate test: untrusted CA rejected in hostVerifier
{
  const hostPriv = generateKeyPairSync('ed25519').private;
  const hostCert = signOpenSSHCert(hostPriv, wrongCA, {
    certType: CERT_TYPES.HOST,
    keyId: 'rogue-host-cert',
    validPrincipals: ['sora.c.googlers.com'],
  });

  const { client, server } = setup('Reject untrusted Host Certificate CA', {
    client: {
      username: 'Test',
      privateKey: generateKeyPairSync('ed25519').private,
      algorithms: {
        serverHostKey: CERT_SERVER_HOST_KEY,
      },
      hostVerifier: mustCall((rawKey) => {
        const parsed = parseKey(rawKey);
        return parsed.verifyCertificate(hostCA);
      }),
    },
    server: {
      hostKeys: [{ key: hostPriv, certificate: hostCert.openssh }],
    },
    noForceClientReady: true,
    noForceServerReady: true,
    noClientError: true,
    noServerError: true,
    debug,
  });

  client.on('ready', mustNotCall());
  client.on('error', mustCall((err) => {
    assert.strictEqual(err.level, 'handshake');
    assert(/verification failed/i.test(err.message));
    server.close();
  }));
  server.on('connection', mustCall((conn) => {
    conn.on('error', () => {});
  }));
}
