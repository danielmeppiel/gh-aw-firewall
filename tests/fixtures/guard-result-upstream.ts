import execa = require('execa');
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';

const API_PROXY_IMAGE = 'ghcr.io/github/gh-aw-firewall/api-proxy:latest';
const API_PROXY_BASE_IMAGE = 'ghcr.io/github/gh-aw-firewall/api-proxy:guard-result-base';
const UPSTREAM_IMAGE = 'awf-guard-result-upstream:test';
const UPSTREAM_CONTAINER = 'awf-guard-result-upstream';

const SERVER_SOURCE = `
'use strict';
const fs = require('fs');
const https = require('https');

const usage = JSON.stringify({
  model: 'gpt-5-mini',
  usage: { prompt_tokens: 1000, completion_tokens: 500 },
});

https.createServer({
  key: fs.readFileSync('/app/server.key'),
  cert: fs.readFileSync('/app/server.crt'),
}, (req, res) => {
  if (req.url === '/usage') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(usage);
    return;
  }
  if (req.url === '/status/403') {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'fixture_forbidden' }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'fixture_not_found' }));
}).listen(443, '0.0.0.0');
`.trimStart();

const UPSTREAM_DOCKERFILE = `
FROM node:22.23.2-alpine3.24
WORKDIR /app
COPY server.js server.key server.crt ./
EXPOSE 443
CMD ["node", "server.js"]
`.trimStart();

const API_PROXY_DOCKERFILE = `
FROM ${API_PROXY_BASE_IMAGE}
USER root
COPY server.crt /tmp/awf-guard-result-test-ca.crt
ENV NODE_EXTRA_CA_CERTS=/tmp/awf-guard-result-test-ca.crt
USER apiproxy
`.trimStart();

export class GuardResultUpstream {
  private directory: string | undefined;

  async start(): Promise<void> {
    this.directory = await fs.mkdtemp(path.join(os.tmpdir(), 'awf-guard-upstream-'));
    const keyPath = path.join(this.directory, 'server.key');
    const certPath = path.join(this.directory, 'server.crt');
    await execa('openssl', [
      'req',
      '-x509',
      '-newkey', 'rsa:2048',
      '-sha256',
      '-nodes',
      '-days', '2',
      '-keyout', keyPath,
      '-out', certPath,
      '-subj', '/CN=host.docker.internal',
      '-addext', 'subjectAltName=DNS:host.docker.internal',
      '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign',
      '-addext', 'extendedKeyUsage=serverAuth',
    ], { stdout: 'ignore', stderr: 'ignore' });

    await Promise.all([
      fs.writeFile(path.join(this.directory, 'server.js'), SERVER_SOURCE),
      fs.writeFile(path.join(this.directory, 'Dockerfile.upstream'), UPSTREAM_DOCKERFILE),
      fs.writeFile(path.join(this.directory, 'Dockerfile.api-proxy'), API_PROXY_DOCKERFILE),
    ]);

    await execa('docker', ['tag', API_PROXY_IMAGE, API_PROXY_BASE_IMAGE]);
    await execa('docker', [
      'build',
      '--pull=false',
      '-t', API_PROXY_IMAGE,
      '-f', path.join(this.directory, 'Dockerfile.api-proxy'),
      this.directory,
    ], { stdout: 'ignore' });
    await execa('docker', [
      'build',
      '--pull=false',
      '-t', UPSTREAM_IMAGE,
      '-f', path.join(this.directory, 'Dockerfile.upstream'),
      this.directory,
    ], { stdout: 'ignore' });
    await execa('docker', ['rm', '-f', UPSTREAM_CONTAINER], { reject: false });
    await execa('docker', [
      'run',
      '-d',
      '--name', UPSTREAM_CONTAINER,
      '-p', '443:443',
      UPSTREAM_IMAGE,
    ]);

    for (let attempt = 0; attempt < 30; attempt++) {
      const probe = await execa('curl', [
        '--fail',
        '--silent',
        '--show-error',
        '--cacert', certPath,
        '--resolve', 'host.docker.internal:443:127.0.0.1',
        'https://host.docker.internal/usage',
      ], { reject: false });
      if (probe.exitCode === 0) return;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    throw new Error('Local guard-result upstream did not become ready');
  }
  async stop(): Promise<void> {
    await execa('docker', ['rm', '-f', UPSTREAM_CONTAINER], { reject: false });
    await execa(
      'docker',
      ['tag', API_PROXY_BASE_IMAGE, API_PROXY_IMAGE],
      { reject: false },
    );
    await execa(
      'docker',
      ['image', 'rm', API_PROXY_BASE_IMAGE, UPSTREAM_IMAGE],
      { reject: false },
    );
    if (this.directory) {
      await fs.rm(this.directory, { recursive: true, force: true });
      this.directory = undefined;
    }
  }
}
