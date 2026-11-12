'use strict';

const crypto = require('crypto');
const { mkdtempSync, rmSync } = require('fs');
const net = require('net');
const { tmpdir } = require('os');
const { join } = require('path');

const { AgentProtocol } = require('../lib/agent.js');
const { parseKey } = require('../lib/protocol/keyParser.js');
const {
  convertSignature,
  readString,
  writeUInt32BE,
} = require('../lib/protocol/utils.js');

const PUB_TO_CERT_TYPE = {
  'ssh-rsa': 'ssh-rsa-cert-v01@openssh.com',
  'ssh-dss': 'ssh-dss-cert-v01@openssh.com',
  'ecdsa-sha2-nistp256': 'ecdsa-sha2-nistp256-cert-v01@openssh.com',
  'ecdsa-sha2-nistp384': 'ecdsa-sha2-nistp384-cert-v01@openssh.com',
  'ecdsa-sha2-nistp521': 'ecdsa-sha2-nistp521-cert-v01@openssh.com',
  'ssh-ed25519': 'ssh-ed25519-cert-v01@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com':
    'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com',
  'sk-ssh-ed25519@openssh.com': 'sk-ssh-ed25519-cert-v01@openssh.com',
};

function sshString(val) {
  const buf = (Buffer.isBuffer(val) ? val : Buffer.from(String(val), 'utf8'));
  const out = Buffer.allocUnsafe(4 + buf.length);
  writeUInt32BE(out, buf.length, 0);
  out.set(buf, 4);
  return out;
}

function sshUInt32(val) {
  const out = Buffer.allocUnsafe(4);
  writeUInt32BE(out, val >>> 0, 0);
  return out;
}

function sshUInt64(val) {
  const big = BigInt(val);
  const out = Buffer.allocUnsafe(8);
  writeUInt32BE(out, Number((big >> 32n) & 0xffffffffn), 0);
  writeUInt32BE(out, Number(big & 0xffffffffn), 4);
  return out;
}

function packStringList(items) {
  if (!items || items.length === 0)
    return Buffer.alloc(0);
  return Buffer.concat(items.map((item) => sshString(item)));
}

function packOptionsMap(mapObj) {
  if (!mapObj)
    return Buffer.alloc(0);
  const keys = Object.keys(mapObj).sort();
  const chunks = [];
  for (const k of keys) {
    const v = mapObj[k];
    chunks.push(sshString(k));
    if (v === '' || v === true || v === null || v === undefined)
      chunks.push(sshString(Buffer.alloc(0)));
    else
      chunks.push(sshString(sshString(v)));
  }
  return Buffer.concat(chunks);
}

function wrapOpenSSHPrivate(pubBlob, privBody) {
  const check = 0x12345678;
  const unpadded = Buffer.concat([
    sshUInt32(check),
    sshUInt32(check),
    privBody,
  ]);
  const padLen = (8 - (unpadded.length % 8)) % 8;
  const pad = Buffer.allocUnsafe(padLen);
  for (let i = 0; i < padLen; ++i)
    pad[i] = (i + 1) & 0xff;

  const fullPriv = Buffer.concat([unpadded, pad]);
  const outer = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'utf8'),
    sshString('none'),
    sshString('none'),
    sshString(Buffer.alloc(0)),
    sshUInt32(1),
    sshString(pubBlob),
    sshString(fullPriv),
  ]);
  const b64 = outer.toString('base64').replace(/(.{70})/g, '$1\n');
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n`
         + '-----END OPENSSH PRIVATE KEY-----\n';
}

// Pure-software simulation of an OpenSSH FIDO2/U2F security key (`sk-*`).
// Never interacts with hardware tokens or real ssh-agent sockets.
function generateMockSKKey(kind, opts = {}) {
  const application = opts.application || 'ssh:mock-fido';
  const comment = opts.comment || `mock-sk-${kind}`;
  const flagsDefault = (opts.flags !== undefined ? opts.flags : 0x01);
  const keyHandle = opts.keyHandle || crypto.randomBytes(32);

  if (kind === 'ecdsa') {
    const type = 'sk-ecdsa-sha2-nistp256@openssh.com';
    const ecdh = crypto.createECDH('prime256v1');
    ecdh.generateKeys();
    const q = ecdh.getPublicKey();
    const { privateKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
    });
    // Export JWK from generated keypair so public point Q and private d match
    const jwk = privateKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x, 'base64url');
    const y = Buffer.from(jwk.y, 'base64url');
    const pubPoint = Buffer.concat([Buffer.from([0x04]), x, y]);

    const pubBlob = Buffer.concat([
      sshString(type),
      sshString('nistp256'),
      sshString(pubPoint),
      sshString(application),
    ]);
    const privBody = Buffer.concat([
      sshString(type),
      sshString('nistp256'),
      sshString(pubPoint),
      sshString(application),
      Buffer.from([flagsDefault]),
      sshString(keyHandle),
      sshString(Buffer.alloc(0)), // reserved
      sshString(comment),
    ]);
    const pubSSHText = `${type} ${pubBlob.toString('base64')} ${comment}`;
    const privOpenSSHText = wrapOpenSSHPrivate(pubBlob, privBody);

    let counterSeq = 0;
    const signSK = (data, flags = flagsDefault, counter = ++counterSeq) => {
      const appHash = crypto.createHash('sha256').update(application).digest();
      const dataHash = crypto.createHash('sha256').update(data).digest();
      const signed = Buffer.concat([
        appHash,
        Buffer.from([flags]),
        sshUInt32(counter),
        dataHash,
      ]);
      const derSig = crypto.sign('sha256', signed, privateKey);
      const rawSig = convertSignature(derSig, 'ecdsa-sha2-nistp256');
      return Buffer.concat([
        sshString(rawSig),
        Buffer.from([flags]),
        sshUInt32(counter),
      ]);
    };

    return {
      type,
      application,
      comment,
      keyHandle,
      pubBlob,
      pubSSHText,
      privOpenSSHText,
      signSK,
      _unusedQ: q,
    };
  }

  if (kind === 'ed25519') {
    const type = 'sk-ssh-ed25519@openssh.com';
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const rawPub = Buffer.from(jwk.x, 'base64url');

    const pubBlob = Buffer.concat([
      sshString(type),
      sshString(rawPub),
      sshString(application),
    ]);
    const privBody = Buffer.concat([
      sshString(type),
      sshString(rawPub),
      sshString(application),
      Buffer.from([flagsDefault]),
      sshString(keyHandle),
      sshString(Buffer.alloc(0)), // reserved
      sshString(comment),
    ]);
    const pubSSHText = `${type} ${pubBlob.toString('base64')} ${comment}`;
    const privOpenSSHText = wrapOpenSSHPrivate(pubBlob, privBody);

    let counterSeq = 0;
    const signSK = (data, flags = flagsDefault, counter = ++counterSeq) => {
      const appHash = crypto.createHash('sha256').update(application).digest();
      const dataHash = crypto.createHash('sha256').update(data).digest();
      const signed = Buffer.concat([
        appHash,
        Buffer.from([flags]),
        sshUInt32(counter),
        dataHash,
      ]);
      const rawSig = crypto.sign(null, signed, privateKey);
      return Buffer.concat([
        sshString(rawSig),
        Buffer.from([flags]),
        sshUInt32(counter),
      ]);
    };

    return {
      type,
      application,
      comment,
      keyHandle,
      pubBlob,
      pubSSHText,
      privOpenSSHText,
      signSK,
    };
  }

  throw new Error(`Unsupported mock SK kind: ${kind}`);
}

// Pure-JS OpenSSH certificate signer (PROTOCOL.certkeys).
function signOpenSSHCert(subjectKey, caKey, opts = {}) {
  const isRawSubj =
    (Buffer.isBuffer(subjectKey) || typeof subjectKey === 'string');
  let parsedSubj = (isRawSubj ? parseKey(subjectKey) : subjectKey);
  if (Array.isArray(parsedSubj))
    parsedSubj = parsedSubj[0];
  if (parsedSubj instanceof Error)
    throw parsedSubj;

  let parsedCA = (Buffer.isBuffer(caKey) || typeof caKey === 'string'
                  ? parseKey(caKey)
                  : caKey);
  if (Array.isArray(parsedCA))
    parsedCA = parsedCA[0];
  if (parsedCA instanceof Error)
    throw parsedCA;

  const pubBlob = parsedSubj.getPublicSSH();
  const baseType = readString(pubBlob, 0, true);
  const certAlgo = PUB_TO_CERT_TYPE[baseType];
  if (!certAlgo)
    throw new Error(`Cannot create OpenSSH certificate for ${baseType}`);

  const pubFields = pubBlob.subarray(4 + Buffer.byteLength(baseType));
  const nonce = opts.nonce || crypto.randomBytes(32);
  const serial = (opts.serial !== undefined ? opts.serial : 1n);
  const certType = (opts.certType !== undefined ? opts.certType : 1);
  const keyId = (opts.keyId !== undefined ? opts.keyId : 'test-cert');
  const validPrincipals = opts.validPrincipals || [];
  const validAfter = (opts.validAfter !== undefined ? opts.validAfter : 0n);
  const validBefore = (opts.validBefore !== undefined
                       ? opts.validBefore
                       : 0xffffffffffffffffn);
  const criticalOptions = opts.criticalOptions || {};
  const extensions = opts.extensions || (certType === 1
    ? {
        'permit-X11-forwarding': '',
        'permit-agent-forwarding': '',
        'permit-port-forwarding': '',
        'permit-pty': '',
        'permit-user-rc': '',
      }
    : {});

  const caPubBlob = parsedCA.getPublicSSH();
  const signedPortion = Buffer.concat([
    sshString(certAlgo),
    sshString(nonce),
    pubFields,
    sshUInt64(serial),
    sshUInt32(certType),
    sshString(keyId),
    sshString(packStringList(validPrincipals)),
    sshUInt64(validAfter),
    sshUInt64(validBefore),
    sshString(packOptionsMap(criticalOptions)),
    sshString(packOptionsMap(extensions)),
    sshString(Buffer.alloc(0)), // reserved
    sshString(caPubBlob),
  ]);

  let sigAlgo = opts.caSigAlgo;
  let hashAlgo;
  if (!sigAlgo) {
    if (parsedCA.type === 'ssh-rsa') {
      sigAlgo = 'rsa-sha2-512';
      hashAlgo = 'sha512';
    } else {
      sigAlgo = parsedCA.type;
    }
  } else if (sigAlgo === 'rsa-sha2-256') {
    hashAlgo = 'sha256';
  } else if (sigAlgo === 'rsa-sha2-512') {
    hashAlgo = 'sha512';
  } else if (sigAlgo === 'ssh-rsa') {
    hashAlgo = 'sha1';
  }

  let rawSig = parsedCA.sign(signedPortion, hashAlgo);
  if (rawSig instanceof Error)
    throw rawSig;
  rawSig = convertSignature(rawSig, parsedCA.type);

  const sigBlob = Buffer.concat([
    sshString(sigAlgo),
    sshString(rawSig),
  ]);

  const certBlob = Buffer.concat([
    signedPortion,
    sshString(sigBlob),
  ]);
  const comment = opts.comment || keyId;
  const openssh = `${certAlgo} ${certBlob.toString('base64')} ${comment}`;

  return {
    type: certAlgo,
    blob: certBlob,
    openssh,
  };
}

// Starts a local AgentProtocol server on an ephemeral Unix socket / named pipe.
function createMockAgentServer(entries, cb) {
  let tmpDir = null;
  let sockPath;
  if (process.platform === 'win32') {
    const id = crypto.randomBytes(8).toString('hex');
    sockPath = `\\\\.\\pipe\\ssh2-mock-agent-${process.pid}-${id}`;
  } else {
    tmpDir = mkdtempSync(join(tmpdir(), 'ssh2-agent-'));
    sockPath = join(tmpDir, 'agent.sock');
  }

  const normalized = entries.map((entry) => {
    let pubKey = entry.pubKey;
    if (Buffer.isBuffer(pubKey) || typeof pubKey === 'string')
      pubKey = parseKey(pubKey);
    return {
      pubKey,
      pubBlob: pubKey.getPublicSSH(),
      sign: entry.sign,
    };
  });

  const server = net.createServer((sock) => {
    const proto = new AgentProtocol(false);
    proto.on('identities', (req) => {
      proto.getIdentitiesReply(req, normalized.map((e) => e.pubKey));
    });
    proto.on('sign', (req, pubKey, data, options) => {
      const incoming = pubKey.getPublicSSH();
      const match = normalized.find((e) => e.pubBlob.equals(incoming));
      if (!match)
        return proto.failureReply(req);
      try {
        const sig = match.sign(data, options, pubKey);
        if (!sig || sig instanceof Error)
          return proto.failureReply(req);
        proto.signReply(req, sig);
      } catch {
        proto.failureReply(req);
      }
    });
    sock.pipe(proto).pipe(sock);
  });

  let closed = false;
  const close = (done) => {
    if (closed) {
      if (done)
        done();
      return;
    }
    closed = true;
    server.close(() => {
      if (tmpDir) {
        try {
          rmSync(tmpDir, { recursive: true, force: true });
        } catch {}
      }
      if (done)
        done();
    });
  };

  server.listen(sockPath, () => {
    cb(null, { sockPath, server, close });
  });
}

module.exports = {
  createMockAgentServer,
  generateMockSKKey,
  PUB_TO_CERT_TYPE,
  signOpenSSHCert,
  sshString,
  sshUInt32,
  sshUInt64,
};
