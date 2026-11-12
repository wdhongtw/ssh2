'use strict';

const assert = require('assert');

const { generateKeyPairSync } = require('../lib/keygen.js');
const {
  attachCertificate,
  CERT_TYPES,
  getCertBaseType,
  isCertType,
  isSKType,
  parseDERKey,
  parseKey,
} = require('../lib/protocol/keyParser.js');

const { fixtureKey } = require('./common.js');
const {
  generateMockSKKey,
  signOpenSSHCert,
  sshString,
} = require('./common-cert.js');

// 1. Helper predicates & CERT_TYPES mapping
{
  assert.strictEqual(isCertType('ssh-ed25519-cert-v01@openssh.com'), true);
  assert.strictEqual(
    isCertType('sk-ecdsa-sha2-nistp256-cert-v01@openssh.com'),
    true
  );
  assert.strictEqual(isCertType('rsa-sha2-512-cert-v01@openssh.com'), true);
  assert.strictEqual(isCertType('sk-ecdsa-sha2-nistp256@openssh.com'), false);
  assert.strictEqual(isCertType('ssh-ed25519'), false);

  assert.strictEqual(
    getCertBaseType('sk-ecdsa-sha2-nistp256-cert-v01@openssh.com'),
    'sk-ecdsa-sha2-nistp256@openssh.com'
  );
  assert.strictEqual(
    getCertBaseType('sk-ssh-ed25519-cert-v01@openssh.com'),
    'sk-ssh-ed25519@openssh.com'
  );
  assert.strictEqual(
    getCertBaseType('rsa-sha2-512-cert-v01@openssh.com'),
    'rsa-sha2-512'
  );
  assert.strictEqual(
    getCertBaseType('rsa-sha2-256-cert-v01@openssh.com'),
    'rsa-sha2-256'
  );
  assert.strictEqual(
    getCertBaseType('ssh-rsa-cert-v01@openssh.com'),
    'ssh-rsa'
  );
  assert.strictEqual(getCertBaseType('ssh-ed25519'), 'ssh-ed25519');

  assert.strictEqual(isSKType('sk-ecdsa-sha2-nistp256@openssh.com'), true);
  assert.strictEqual(
    isSKType('sk-ecdsa-sha2-nistp256-cert-v01@openssh.com'),
    true
  );
  assert.strictEqual(isSKType('sk-ssh-ed25519@openssh.com'), true);
  assert.strictEqual(isSKType('sk-ssh-ed25519-cert-v01@openssh.com'), true);
  assert.strictEqual(isSKType('ecdsa-sha2-nistp256'), false);
  assert.strictEqual(typeof CERT_TYPES.USER, 'number');
  assert.strictEqual(CERT_TYPES.USER, 1);
  assert.strictEqual(CERT_TYPES.HOST, 2);
}

// Prepare CAs (RSA, ECDSA-P256, Ed25519)
const rsaCA = fixtureKey('openssh_new_rsa').key;
const ecdsaCA = parseKey(
  generateKeyPairSync('ecdsa', { bits: 256 }).private
);
const ed25519CA = parseKey(generateKeyPairSync('ed25519').private);

// Prepare subject keys across all supported algorithms
const rsaSubj = parseKey(generateKeyPairSync('rsa', { bits: 2048 }).private);
const p256Subj = parseKey(generateKeyPairSync('ecdsa', { bits: 256 }).private);
const p384Subj = parseKey(generateKeyPairSync('ecdsa', { bits: 384 }).private);
const p521Subj = parseKey(generateKeyPairSync('ecdsa', { bits: 521 }).private);
const edSubj = parseKey(generateKeyPairSync('ed25519').private);
const skEcdsa = generateMockSKKey('ecdsa', {
  application: 'ssh:corp-fido',
  comment: 'corp-ecdsa-sk',
});
const skEd25519 = generateMockSKKey('ed25519', {
  application: 'ssh:corp-ed25519',
  comment: 'corp-ed25519-sk',
});

// 2. Plain & private SK key parsing + signature verification
for (const sk of [skEcdsa, skEd25519]) {
  const pubParsed = parseKey(sk.pubSSHText);
  assert(!(pubParsed instanceof Error), `Failed parsing ${sk.type} pub`);
  assert.strictEqual(pubParsed.type, sk.type);
  assert.strictEqual(pubParsed.comment, sk.comment);
  assert.strictEqual(pubParsed.isPrivateKey(), false);
  assert.strictEqual(pubParsed.isCertificate(), false);
  assert.strictEqual(pubParsed.getCertificateInfo(), null);
  assert.strictEqual(pubParsed.verifyCertificate(), false);
  assert.strictEqual(pubParsed.getApplication(), sk.application);
  assert.deepStrictEqual(pubParsed.getPublicSSH(), sk.pubBlob);
  assert(pubParsed.sign(Buffer.from('test')) instanceof Error);

  const privParsed = parseKey(sk.privOpenSSHText);
  assert(!(privParsed instanceof Error), `Failed parsing ${sk.type} priv`);
  assert.strictEqual(privParsed.type, sk.type);
  assert.strictEqual(privParsed.comment, sk.comment);
  assert.strictEqual(privParsed.isPrivateKey(), false);
  assert.strictEqual(privParsed.getApplication(), sk.application);
  assert.deepStrictEqual(privParsed.getKeyHandle(), sk.keyHandle);
  assert.deepStrictEqual(privParsed.getPublicSSH(), sk.pubBlob);

  const binParsed = parseKey(sk.pubBlob);
  assert(!(binParsed instanceof Error));
  assert.strictEqual(binParsed.type, sk.type);
  assert.strictEqual(binParsed.getApplication(), sk.application);

  const msg = Buffer.from('fido2-u2f-auth-challenge');
  const sig = sk.signSK(msg, 0x05, 99);
  assert.strictEqual(pubParsed.verify(msg, sig), true);
  assert.strictEqual(privParsed.verify(msg, sig), true);

  // Tamper message, flags, or counter -> must fail verification
  assert.strictEqual(pubParsed.verify(Buffer.from('wrong'), sig), false);
  const badFlagsSig = Buffer.from(sig);
  badFlagsSig[badFlagsSig.length - 5] ^= 0x01;
  assert.strictEqual(pubParsed.verify(msg, badFlagsSig), false);
  const badCounterSig = Buffer.from(sig);
  badCounterSig[badCounterSig.length - 1] ^= 0x01;
  assert.strictEqual(pubParsed.verify(msg, badCounterSig), false);
}

// 3. Full matrix of user & host certificates + CA verification + tampering
const matrix = [
  {
    name: 'RSA user cert signed by RSA CA (rsa-sha2-512)',
    subj: rsaSubj,
    ca: rsaCA,
    caSigAlgo: 'rsa-sha2-512',
    certType: CERT_TYPES.USER,
  },
  {
    name: 'RSA host cert signed by RSA CA (rsa-sha2-256)',
    subj: rsaSubj,
    ca: rsaCA,
    caSigAlgo: 'rsa-sha2-256',
    certType: CERT_TYPES.HOST,
  },
  {
    name: 'ECDSA-P256 user cert signed by Ed25519 CA',
    subj: p256Subj,
    ca: ed25519CA,
    certType: CERT_TYPES.USER,
  },
  {
    name: 'ECDSA-P384 user cert signed by ECDSA CA',
    subj: p384Subj,
    ca: ecdsaCA,
    certType: CERT_TYPES.USER,
  },
  {
    name: 'ECDSA-P521 host cert signed by Ed25519 CA',
    subj: p521Subj,
    ca: ed25519CA,
    certType: CERT_TYPES.HOST,
  },
  {
    name: 'Ed25519 user cert signed by RSA CA',
    subj: edSubj,
    ca: rsaCA,
    certType: CERT_TYPES.USER,
  },
  {
    name: 'SK-ECDSA user cert signed by Ed25519 CA',
    subj: parseKey(skEcdsa.pubSSHText),
    ca: ed25519CA,
    certType: CERT_TYPES.USER,
    sk: skEcdsa,
  },
  {
    name: 'SK-Ed25519 user cert signed by ECDSA CA',
    subj: parseKey(skEd25519.pubSSHText),
    ca: ecdsaCA,
    certType: CERT_TYPES.USER,
    sk: skEd25519,
  },
];

for (const tc of matrix) {
  const serial = 0x0102030405060708n;
  const validAfter = 1700000000n;
  const validBefore = 1900000000n;
  const principals = (tc.certType === CERT_TYPES.HOST
                      ? ['sora.c.googlers.com', '*.c.googlers.com']
                      : ['wdhongtw', 'admin']);
  const criticalOptions = (tc.certType === CERT_TYPES.USER
                           ? {
                               'force-command': '/usr/bin/id',
                               'source-address': '10.0.0.0/8',
                             }
                           : {});
  const extensions = (tc.certType === CERT_TYPES.USER
                      ? {
                          'no-touch-required': '',
                          'permit-pty': '',
                        }
                      : {});

  const cert = signOpenSSHCert(tc.subj, tc.ca, {
    serial,
    certType: tc.certType,
    keyId: tc.name,
    validPrincipals: principals,
    validAfter,
    validBefore,
    criticalOptions,
    extensions,
    caSigAlgo: tc.caSigAlgo,
  });

  // Parse from OpenSSH printable text, binary Buffer, and parseDERKey
  const fromText = parseKey(cert.openssh);
  const fromBuf = parseKey(cert.blob);
  const fromDER = parseDERKey(cert.blob, cert.type);

  for (const parsed of [fromText, fromBuf, fromDER]) {
    assert(!(parsed instanceof Error), `${tc.name}: ${parsed}`);
    assert.strictEqual(parsed.type, cert.type);
    assert.strictEqual(parsed.isCertificate(), true);
    assert.deepStrictEqual(parsed.getPublicSSH(), cert.blob);
    assert.strictEqual(parsed.getPublicPEM(), tc.subj.getPublicPEM());

    const info = parsed.getCertificateInfo();
    assert(info !== null);
    assert.strictEqual(info.serial, serial);
    assert.strictEqual(info.certType, tc.certType);
    assert.strictEqual(info.keyId, tc.name);
    assert.deepStrictEqual(info.validPrincipals, principals);
    assert.strictEqual(info.validAfter, validAfter);
    assert.strictEqual(info.validBefore, validBefore);
    assert.deepStrictEqual(info.criticalOptions, criticalOptions);
    assert.deepStrictEqual(info.extensions, extensions);
    assert.deepStrictEqual(info.signatureKey, tc.ca.getPublicSSH());

    // CA signature verification: self-consistent + pinned trusted CA
    assert.strictEqual(parsed.verifyCertificate(), true);
    assert.strictEqual(parsed.verifyCertificate(tc.ca), true);
    assert.strictEqual(parsed.verifyCertificate(tc.ca.getPublicSSH()), true);

    // Wrong CA must fail
    const wrongCA = (tc.ca === ed25519CA ? ecdsaCA : ed25519CA);
    assert.strictEqual(parsed.verifyCertificate(wrongCA), false);

    if (tc.sk) {
      assert.strictEqual(parsed.getApplication(), tc.sk.application);
      const challenge = Buffer.from(`challenge-${tc.name}`);
      const skSig = tc.sk.signSK(challenge, 0x01, 7);
      assert.strictEqual(parsed.verify(challenge, skSig), true);
    } else {
      const bound = attachCertificate(tc.subj, parsed);
      assert(!(bound instanceof Error), `${tc.name}: ${bound}`);
      assert.strictEqual(bound.isPrivateKey(), true);
      assert.strictEqual(bound.isCertificate(), true);
      assert.strictEqual(bound.type, cert.type);
      assert.deepStrictEqual(bound.getPublicSSH(), cert.blob);

      const challenge = Buffer.from(`challenge-${tc.name}`);
      const sig = bound.sign(challenge);
      assert(!(sig instanceof Error));
      assert.strictEqual(parsed.verify(challenge, sig), true);
    }
  }

  // Tamper 1 byte inside signed certificate body -> verifyCertificate() false
  const tamperedBlob = Buffer.from(cert.blob);
  const keyIdIdx = tamperedBlob.indexOf(Buffer.from(tc.name));
  assert(keyIdIdx > 0);
  tamperedBlob[keyIdIdx] ^= 0x01;
  const tamperedParsed = parseKey(tamperedBlob);
  assert(!(tamperedParsed instanceof Error));
  assert.strictEqual(tamperedParsed.verifyCertificate(tc.ca), false);
  assert.strictEqual(tamperedParsed.verifyCertificate(), false);
}

// 4. Negative / validation edge cases
{
  // rsa-sha2-512-cert-v01@openssh.com is a sig algo, illegal as cert blob type
  const fakeCert = Buffer.concat([
    sshString('rsa-sha2-512-cert-v01@openssh.com'),
    sshString(Buffer.alloc(32)),
  ]);
  assert(
    parseDERKey(fakeCert, 'rsa-sha2-512-cert-v01@openssh.com') instanceof Error
  );

  // attachCertificate error cases
  const edCert = signOpenSSHCert(edSubj, ed25519CA);
  assert(attachCertificate(rsaSubj, edCert.openssh) instanceof Error);
  assert(
    attachCertificate(parseKey(edSubj.getPublicSSH()), edCert.openssh)
      instanceof Error
  );
  assert(attachCertificate(edSubj, edSubj.getPublicSSH()) instanceof Error);
}

console.log('All protocol certificate & SK unit tests passed!');
