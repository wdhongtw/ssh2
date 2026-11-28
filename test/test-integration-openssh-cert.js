'use strict';

const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const {
  chmodSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} = require('fs');
const net = require('net');
const { tmpdir, userInfo } = require('os');
const { join } = require('path');

const {
  Client,
  Server,
  utils: {
    CERT_SERVER_HOST_KEY,
    CERT_TYPES,
    parseKey,
  },
} = require('../lib/index.js');

const { mustCall } = require('./common.js');
const {
  createMockAgentServer,
  generateMockSKKey,
} = require('./common-cert.js');

if (process.platform === 'win32') {
  console.log('Skipping OpenSSH certificate integration tests on Windows');
  process.exit(0);
}

const SPAWN_OPTS = {
  windowsHide: true,
  env: { ...process.env, SSH_AUTH_SOCK: '' },
};

function findBinary(name, fallbacks = []) {
  const probe = spawnSync('which', [name], SPAWN_OPTS);
  if (probe.status === 0) {
    const p = probe.stdout.toString().trim();
    if (p)
      return p;
  }
  for (const cand of fallbacks) {
    if (existsSync(cand))
      return cand;
  }
  return null;
}

const sshBin = findBinary('ssh');
const sshKeygenBin = findBinary('ssh-keygen');
const sshAgentBin = findBinary('ssh-agent');
const sshAddBin = findBinary('ssh-add');
const sshdBin = (existsSync('/usr/sbin/sshd')
                 ? '/usr/sbin/sshd'
                 : findBinary('sshd', ['/usr/local/sbin/sshd']));

if (!sshBin || !sshKeygenBin) {
  console.error('OpenSSH ssh and ssh-keygen are required for these tests');
  process.exitCode = 5;
  return;
}

{
  const verOut = spawnSync(sshBin, ['-V'], SPAWN_OPTS);
  const banner = (verOut.stdout.toString() + verOut.stderr.toString()).trim();
  console.log(`Testing certificates with ${banner}`);
}

const workDir = mkdtempSync(join(tmpdir(), 'ssh2-openssh-cert-'));
process.on('exit', () => {
  try {
    rmSync(workDir, { recursive: true, force: true });
  } catch {}
});

function runKeygen(args) {
  const res = spawnSync(sshKeygenBin, args, SPAWN_OPTS);
  if (res.status !== 0) {
    throw new Error(
      `ssh-keygen ${args.join(' ')} failed: ${res.stderr.toString()}`
    );
  }
  return res.stdout.toString();
}

// Generate User CA & Host CA with real OpenSSH ssh-keygen
const userCAPath = join(workDir, 'user_ca');
const hostCAPath = join(workDir, 'host_ca');
runKeygen(['-q', '-t', 'ed25519', '-N', '', '-f', userCAPath]);
runKeygen(['-q', '-t', 'rsa', '-b', '2048', '-N', '', '-f', hostCAPath]);
const userCAPub = readFileSync(`${userCAPath}.pub`, 'utf8');
const hostCAPub = readFileSync(`${hostCAPath}.pub`, 'utf8');

// Generate RSA, ECDSA, Ed25519 user keys & host keys via ssh-keygen
const rsaUserPath = join(workDir, 'id_rsa');
const ecdsaUserPath = join(workDir, 'id_ecdsa');
const edUserPath = join(workDir, 'id_ed25519');
runKeygen(['-q', '-t', 'rsa', '-b', '2048', '-N', '', '-f', rsaUserPath]);
runKeygen(['-q', '-t', 'ecdsa', '-b', '256', '-N', '', '-f', ecdsaUserPath]);
runKeygen(['-q', '-t', 'ed25519', '-N', '', '-f', edUserPath]);

const rsaHostPath = join(workDir, 'ssh_host_rsa_key');
const edHostPath = join(workDir, 'ssh_host_ed25519_key');
runKeygen(['-q', '-t', 'rsa', '-b', '2048', '-N', '', '-f', rsaHostPath]);
runKeygen(['-q', '-t', 'ed25519', '-N', '', '-f', edHostPath]);

// Generate mock FIDO2 SK public keys & sign them with real ssh-keygen -s!
const skEcdsa = generateMockSKKey('ecdsa', { application: 'ssh:sora-mock' });
const skEd = generateMockSKKey('ed25519', { application: 'ssh:sora-mock-ed' });
const skEcdsaPubPath = join(workDir, 'id_ecdsa_sk.pub');
const skEdPubPath = join(workDir, 'id_ed25519_sk.pub');
writeFileSync(skEcdsaPubPath, `${skEcdsa.pubSSHText}\n`, { mode: 0o600 });
writeFileSync(skEdPubPath, `${skEd.pubSSHText}\n`, { mode: 0o600 });

const localUser = userInfo().username;

// Sign all user certs & host certs with real OpenSSH ssh-keygen -s
for (const [id, pubPath] of [
  ['rsa-user', `${rsaUserPath}.pub`],
  ['ecdsa-user', `${ecdsaUserPath}.pub`],
  ['ed25519-user', `${edUserPath}.pub`],
  ['sk-ecdsa-user', skEcdsaPubPath],
  ['sk-ed25519-user', skEdPubPath],
]) {
  runKeygen([
    '-q', '-s', userCAPath,
    '-I', id,
    '-z', '42',
    '-n', `${localUser},CertTestUser`,
    '-V', '-5m:+1h',
    pubPath,
  ]);
}

for (const [id, pubPath] of [
  ['rsa-host', `${rsaHostPath}.pub`],
  ['ed25519-host', `${edHostPath}.pub`],
]) {
  runKeygen([
    '-q', '-s', hostCAPath,
    '-h',
    '-I', id,
    '-z', '99',
    '-n', '127.0.0.1,localhost',
    '-V', '-5m:+1h',
    pubPath,
  ]);
}

// 1. Verify ssh2 parses and cryptographically validates real ssh-keygen certs
{
  const certFiles = [
    [`${rsaUserPath}-cert.pub`, userCAPub, CERT_TYPES.USER, 42n],
    [`${ecdsaUserPath}-cert.pub`, userCAPub, CERT_TYPES.USER, 42n],
    [`${edUserPath}-cert.pub`, userCAPub, CERT_TYPES.USER, 42n],
    [join(workDir, 'id_ecdsa_sk-cert.pub'), userCAPub, CERT_TYPES.USER, 42n],
    [join(workDir, 'id_ed25519_sk-cert.pub'), userCAPub, CERT_TYPES.USER, 42n],
    [`${rsaHostPath}-cert.pub`, hostCAPub, CERT_TYPES.HOST, 99n],
    [`${edHostPath}-cert.pub`, hostCAPub, CERT_TYPES.HOST, 99n],
  ];

  for (const [certPath, caPub, expectedType, expectedSerial] of certFiles) {
    const raw = readFileSync(certPath, 'utf8');
    const parsed = parseKey(raw);
    assert(
      !(parsed instanceof Error),
      `Failed to parse ${certPath}: ${parsed}`
    );
    assert.strictEqual(parsed.isCertificate(), true);
    assert.strictEqual(parsed.verifyCertificate(caPub), true);
    assert.strictEqual(parsed.verifyCertificate(
      caPub === userCAPub ? hostCAPub : userCAPub
    ), false);
    const info = parsed.getCertificateInfo();
    assert.strictEqual(info.certType, expectedType);
    assert.strictEqual(info.serial, expectedSerial);
  }
}

// Helper to run async test steps sequentially for deterministic subprocesses
const tasks = [];
function addTask(name, fn) {
  tasks.push({ name, fn });
}

// 2. Real OpenSSH `ssh -F none` client -> ssh2 Server (HostCert + UserCert)
const USER_KINDS = ['rsa', 'ecdsa', 'ed25519', 'sk-ecdsa', 'sk-ed25519'];
for (const hostKind of ['rsa', 'ed25519']) {
  const hostKeyPath = (hostKind === 'rsa' ? rsaHostPath : edHostPath);
  const hostCertPath = `${hostKeyPath}-cert.pub`;

  for (const userKind of USER_KINDS) {
    addTask(
      `OpenSSH ssh client (${userKind} cert) -> ssh2 Server (${hostKind} cert)`,
      (done) => {
        const knownHostsPath = join(
          workDir,
          `known_hosts_${hostKind}_${userKind}`
        );
        writeFileSync(
          knownHostsPath,
          `@cert-authority 127.0.0.1,localhost ${hostCAPub}`,
          { mode: 0o600 }
        );

        let mockAgent = null;
        const startServerAndClient = (agentSock) => {
          const server = new Server({
            hostKeys: [{
              key: readFileSync(hostKeyPath),
              certificate: readFileSync(hostCertPath),
            }],
          }, mustCall((conn) => {
            conn.on('authentication', (ctx) => {
              if (ctx.method !== 'publickey')
                return ctx.reject(['publickey']);

              const certKey = parseKey(ctx.key.data);
              assert(!(certKey instanceof Error));
              assert.strictEqual(certKey.isCertificate(), true);
              assert.strictEqual(certKey.verifyCertificate(userCAPub), true);
              const info = certKey.getCertificateInfo();
              assert.strictEqual(info.certType, CERT_TYPES.USER);
              assert(info.validPrincipals.includes(ctx.username));

              if (ctx.signature) {
                assert.strictEqual(
                  certKey.verify(ctx.blob, ctx.signature, ctx.hashAlgo),
                  true
                );
              }
              ctx.accept();
            }).on('ready', mustCall(() => {
              conn.on('session', mustCall((accept) => {
                accept().on('exec', mustCall((acceptExec, rejectExec, info) => {
                  assert.strictEqual(info.command, 'echo pong');
                  const stream = acceptExec();
                  stream.write('pong\n');
                  stream.exit(0);
                  stream.end();
                }));
              }));
            }));
          }));

          server.listen(0, '127.0.0.1', mustCall(() => {
            const { port } = server.address();
            const sshArgs = [
              '-F', 'none',
              '-o', `UserKnownHostsFile=${knownHostsPath}`,
              '-o', 'GlobalKnownHostsFile=/dev/null',
              '-o', 'StrictHostKeyChecking=yes',
              '-o', 'BatchMode=yes',
              '-o', 'PreferredAuthentications=publickey',
              '-p', String(port),
            ];
            const env = { ...process.env, SSH_AUTH_SOCK: agentSock || '' };

            if (userKind === 'rsa') {
              sshArgs.push(
                '-o', 'IdentitiesOnly=yes',
                '-i', rsaUserPath,
                '-o', `CertificateFile=${rsaUserPath}-cert.pub`
              );
            } else if (userKind === 'ecdsa') {
              sshArgs.push(
                '-o', 'IdentitiesOnly=yes',
                '-i', ecdsaUserPath,
                '-o', `CertificateFile=${ecdsaUserPath}-cert.pub`
              );
            } else if (userKind === 'ed25519') {
              sshArgs.push(
                '-o', 'IdentitiesOnly=yes',
                '-i', edUserPath,
                '-o', `CertificateFile=${edUserPath}-cert.pub`
              );
            } else {
              sshArgs.push(
                '-o', 'IdentityFile=none',
                '-o',
                'PubkeyAcceptedAlgorithms='
                  + '+sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,'
                  + 'sk-ssh-ed25519-cert-v01@openssh.com'
              );
            }

            sshArgs.push('CertTestUser@127.0.0.1', 'echo pong');

            const child = spawn(sshBin, sshArgs, {
              windowsHide: true,
              env,
            });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (d) => { stdout += d; });
            child.stderr.on('data', (d) => { stderr += d; });
            child.on('close', mustCall((code) => {
              server.close(() => {
                const finish = () => {
                  assert.strictEqual(
                    code,
                    0,
                    `ssh exited ${code}: ${stderr}`
                  );
                  assert.strictEqual(stdout.trim(), 'pong');
                  done();
                };
                if (mockAgent)
                  mockAgent.close(finish);
                else
                  finish();
              });
            }));
          }));
        };

        if (userKind === 'sk-ecdsa') {
          const skCert = readFileSync(
            join(workDir, 'id_ecdsa_sk-cert.pub'),
            'utf8'
          );
          createMockAgentServer([{
            pubKey: skCert,
            sign: (data) => skEcdsa.signSK(data, 0x01, 21),
          }], (err, agent) => {
            assert.ifError(err);
            mockAgent = agent;
            startServerAndClient(agent.sockPath);
          });
        } else if (userKind === 'sk-ed25519') {
          const skCert = readFileSync(
            join(workDir, 'id_ed25519_sk-cert.pub'),
            'utf8'
          );
          createMockAgentServer([{
            pubKey: skCert,
            sign: (data) => skEd.signSK(data, 0x01, 22),
          }], (err, agent) => {
            assert.ifError(err);
            mockAgent = agent;
            startServerAndClient(agent.sockPath);
          });
        } else {
          startServerAndClient('');
        }
      }
    );
  }
}

// 3. ssh2 Client -> Real OpenSSH `sshd` (HostCert + UserCert + real ssh-agent
//    + simulated FIDO2 SK-cert agent!)
function getFreePort(cb) {
  const srv = net.createServer();
  srv.listen(0, '127.0.0.1', () => {
    const { port } = srv.address();
    srv.close(() => cb(port));
  });
}

if (sshdBin) {
  const testLiveSshd = (done) => {
    getFreePort((port) => {
      const sshdCfgPath = join(workDir, 'sshd_config');
      const pidPath = join(workDir, 'sshd.pid');
      writeFileSync(sshdCfgPath, [
        `Port ${port}`,
        'ListenAddress 127.0.0.1',
        `HostKey ${rsaHostPath}`,
        `HostCertificate ${rsaHostPath}-cert.pub`,
        `TrustedUserCAKeys ${userCAPath}.pub`,
        'AuthorizedKeysFile none',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'UsePAM no',
        'StrictModes no',
        `PidFile ${pidPath}`,
        'PubkeyAcceptedAlgorithms +sk-ecdsa-sha2-nistp256@openssh.com,'
          + 'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,'
          + 'sk-ssh-ed25519@openssh.com,'
          + 'sk-ssh-ed25519-cert-v01@openssh.com',
        '',
      ].join('\n'), { mode: 0o600 });

      const check = spawnSync(sshdBin, ['-t', '-f', sshdCfgPath], SPAWN_OPTS);
      if (check.status !== 0) {
        console.log(
          `Skipping sshd daemon test: ${check.stderr.toString().trim()}`
        );
        return done();
      }

      const sshd = spawn(sshdBin, ['-D', '-e', '-f', sshdCfgPath], SPAWN_OPTS);
      sshd.stdout.resume();
      let sshdReady = false;
      let sshdStderr = '';

      const cleanupSshd = (cb) => {
        if (sshd.exitCode !== null)
          return cb();
        sshd.once('close', () => cb());
        sshd.kill('SIGTERM');
      };

      const waitForPort = (retriesLeft, cb) => {
        const sock = net.connect(port, '127.0.0.1');
        sock.once('connect', () => {
          sock.destroy();
          cb(null);
        });
        sock.once('error', (err) => {
          sock.destroy();
          if (retriesLeft <= 0)
            return cb(err);
          setTimeout(() => waitForPort(retriesLeft - 1, cb), 50);
        });
      };

      sshd.stderr.on('data', (d) => {
        sshdStderr += d.toString();
      });

      waitForPort(40, (err) => {
        if (err) {
          return cleanupSshd(() => {
            assert.fail(`sshd failed to listen: ${err.message}\n${sshdStderr}`);
          });
        }
        sshdReady = true;

        const connectAndAuth = (clientOpts, expectedCertTag, cb) => {
          const conn = new Client();
          let handshakeAlgo = null;
          let hostVerified = false;
          let settled = false;
          const finish = (e) => {
            if (settled)
              return;
            settled = true;
            cb(e);
          };

          conn.on('handshake', (neg) => {
            handshakeAlgo = neg.serverHostKey;
          });
          conn.on('error', (e) => finish(e));
          conn.on('close', () => {
            finish(new Error('Connection closed before authentication ready'));
          });
          conn.on('ready', () => {
            conn.end();
            try {
              assert.strictEqual(hostVerified, true);
              assert.strictEqual(
                handshakeAlgo,
                'rsa-sha2-512-cert-v01@openssh.com'
              );
              if (expectedCertTag) {
                assert(
                  sshdStderr.includes(expectedCertTag),
                  `Expected sshd log to include ${expectedCertTag}, got:\n`
                    + sshdStderr
                );
              }
            } catch (assertErr) {
              return finish(assertErr);
            }
            finish(null);
          });
          conn.connect({
            host: '127.0.0.1',
            port,
            username: localUser,
            algorithms: {
              serverHostKey: CERT_SERVER_HOST_KEY,
            },
            hostVerifier: (rawKey) => {
              const cert = parseKey(rawKey);
              if (cert instanceof Error || !cert.isCertificate())
                return false;
              const info = cert.getCertificateInfo();
              hostVerified = (
                cert.verifyCertificate(hostCAPub)
                && info.certType === CERT_TYPES.HOST
                && info.validPrincipals.includes('127.0.0.1')
              );
              return hostVerified;
            },
            ...clientOpts,
          });
        };

        // Sub-cases against live OpenSSH sshd:
        const clientSubCases = [
          (next) => connectAndAuth({
            privateKey: readFileSync(rsaUserPath),
            certificate: readFileSync(`${rsaUserPath}-cert.pub`),
          }, 'RSA-CERT', next),
          (next) => connectAndAuth({
            privateKey: readFileSync(ecdsaUserPath),
            certificate: readFileSync(`${ecdsaUserPath}-cert.pub`),
          }, 'ECDSA-CERT', next),
          (next) => connectAndAuth({
            privateKey: readFileSync(edUserPath),
            certificate: readFileSync(`${edUserPath}-cert.pub`),
          }, 'ED25519-CERT', next),
          // Simulated FIDO2 sk-ecdsa-sha2-nistp256-cert-v01@openssh.com agent!
          (next) => {
            const skCert = readFileSync(
              join(workDir, 'id_ecdsa_sk-cert.pub'),
              'utf8'
            );
            createMockAgentServer([{
              pubKey: skCert,
              sign: (data) => skEcdsa.signSK(data, 0x01, 55),
            }], (agentErr, mockAgent) => {
              if (agentErr)
                return next(agentErr);
              connectAndAuth(
                { agent: mockAgent.sockPath },
                'ECDSA-SK-CERT',
                (connErr) => {
                  mockAgent.close(() => next(connErr));
                }
              );
            });
          },
          // Simulated FIDO2 sk-ssh-ed25519-cert-v01@openssh.com agent!
          (next) => {
            const skCert = readFileSync(
              join(workDir, 'id_ed25519_sk-cert.pub'),
              'utf8'
            );
            createMockAgentServer([{
              pubKey: skCert,
              sign: (data) => skEd.signSK(data, 0x01, 56),
            }], (agentErr, mockAgent) => {
              if (agentErr)
                return next(agentErr);
              connectAndAuth(
                { agent: mockAgent.sockPath },
                'ED25519-SK-CERT',
                (connErr) => {
                  mockAgent.close(() => next(connErr));
                }
              );
            });
          },
          // Ephemeral real OpenSSH ssh-agent holding RSA key + RSA-CERT
          (next) => {
            if (!sshAgentBin || !sshAddBin)
              return next(null);
            const agentSock = join(workDir, 'real-ephemeral-agent.sock');
            const agentProc = spawn(
              sshAgentBin,
              ['-D', '-a', agentSock],
              SPAWN_OPTS
            );
            agentProc.stdout.resume();
            agentProc.stderr.resume();
            const stopAgent = (cb) => {
              if (agentProc.exitCode !== null)
                return cb();
              agentProc.once('close', () => cb());
              agentProc.kill('SIGTERM');
            };
            const waitSock = (left) => {
              if (existsSync(agentSock)) {
                chmodSync(rsaUserPath, 0o600);
                const addRes = spawnSync(sshAddBin, [rsaUserPath], {
                  windowsHide: true,
                  env: { ...process.env, SSH_AUTH_SOCK: agentSock },
                });
                if (addRes.status !== 0) {
                  return stopAgent(() => next(new Error(
                    `ssh-add failed: ${addRes.stderr.toString()}`
                  )));
                }
                return connectAndAuth(
                  { agent: agentSock },
                  'RSA-CERT',
                  (connErr) => {
                    stopAgent(() => next(connErr));
                  }
                );
              }
              if (left <= 0)
                return stopAgent(() => next(new Error('ssh-agent timeout')));
              setTimeout(() => waitSock(left - 1), 50);
            };
            waitSock(40);
          },
          // Negative test: cert signed by untrusted CA must be rejected by sshd
          (next) => {
            const untrustedUserPath = join(workDir, 'untrusted_ed');
            runKeygen([
              '-q', '-t', 'ed25519', '-N', '', '-f', untrustedUserPath,
            ]);
            runKeygen([
              '-q', '-s', hostCAPath,
              '-I', 'wrong-ca-user',
              '-n', localUser,
              `${untrustedUserPath}.pub`,
            ]);
            connectAndAuth({
              privateKey: readFileSync(untrustedUserPath),
              certificate: readFileSync(`${untrustedUserPath}-cert.pub`),
            }, null, (authErr) => {
              try {
                assert(authErr instanceof Error);
                assert.strictEqual(authErr.level, 'client-authentication');
              } catch (e) {
                return next(e);
              }
              next(null);
            });
          },
        ];

        let idx = 0;
        const runSub = (subErr) => {
          if (subErr || idx >= clientSubCases.length) {
            return cleanupSshd(() => {
              assert.ifError(subErr);
              assert.strictEqual(sshdReady, true);
              done();
            });
          }
          clientSubCases[idx++](runSub);
        };
        runSub(null);
      });
    });
  };
  addTask(
    'ssh2 Client -> Real OpenSSH sshd (HostCert + UserCert + SK)',
    testLiveSshd
  );
}

function runNextTask() {
  if (tasks.length === 0) {
    console.log('All OpenSSH certificate & SK integration tests passed!');
    return;
  }
  const { name, fn } = tasks.shift();
  console.log(`  -> ${name}`);
  fn(mustCall(runNextTask));
}
runNextTask();
