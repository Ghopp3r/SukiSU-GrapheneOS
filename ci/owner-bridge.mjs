// SPDX-License-Identifier: GPL-2.0-only
// Upload public files through the official SDK while the packaging process runs.
import {DefaultArtifactClient} from '@actions/artifact';
import {spawn} from 'node:child_process';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';

export async function run(core) {
  const root = await fs.realpath(path.join(process.env.RUNNER_TEMP, 'kodiak'));
  const socket = path.join(root, 'artifact.sock');
  const artifact = new DefaultArtifactClient();
  const pending = new Set();
  const server = net.createServer(connection => {
    let input = '';
    connection.setEncoding('utf8');
    connection.on('data', chunk => {
      input += chunk;
      if (input.length > 16384) return connection.destroy();
      if (!input.endsWith('\n')) return;
      connection.pause();
      const operation = (async () => {
        try {
          const request = JSON.parse(input);
          if (!/^owner-[a-z0-9-]+$/.test(request.name)) throw Error('Invalid artifact name');
          if (!Array.isArray(request.files) || !request.files.length || request.files.length > 6) {
            throw Error('Invalid file count');
          }
          const base = await fs.realpath(request.directory);
          if (!base.startsWith(root + path.sep)) throw Error('Directory outside the job');
          const files = [];
          for (const name of request.files) {
            if (!/^[A-Za-z0-9_.-]+$/.test(name) || name.includes('..')) {
              throw Error('Invalid file name');
            }
            const pilot = process.env.OWNER_MODE === 'test';
            const message = request.name.startsWith('owner-request-') && name === 'request.json';
            const proof = pilot && request.name.startsWith('owner-proof-') &&
              name === 'verification.json.age';
            const checks = !pilot && request.name.startsWith('owner-subjects-') &&
              name === 'subjects.txt';
            const result = request.name.startsWith('owner-result-') &&
              (pilot ? name === 'verification.json' : name.endsWith('.age'));
            if (!(message || proof || checks || result)) throw Error('Unexpected export type');
            const file = path.join(base, name);
            const stat = await fs.lstat(file);
            if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 4 * 1024 ** 3) {
              throw Error('Unexpected file');
            }
            files.push(file);
          }
          if (request.days !== 1) throw Error('Invalid retention');
          const result = await artifact.uploadArtifact(request.name, files, base, {
            retentionDays: request.days,
            compressionLevel: 0,
          });
          connection.end(JSON.stringify({id: result.id, digest: result.digest}) + '\n');
        } catch (error) {
          connection.end(JSON.stringify({error: error.message}) + '\n');
        }
      })();
      pending.add(operation);
      operation.finally(() => pending.delete(operation));
    });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(socket, resolve);
  });
  await fs.chmod(socket, 0o600);
  // The packaging process receives the read-only repository token, not the SDK runtime token.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) =>
    !name.startsWith('INPUT_') && !name.startsWith('ACTIONS_') && !name.includes('TOKEN')));
  env.GH_TOKEN = core.getInput('github-token', {required: true});
  env.OWNER_ARTIFACT_SOCKET = socket;
  try {
    const status = await new Promise((resolve, reject) => {
      const child = spawn('python', ['-B', 'scripts/owner_release.py', 'package'], {
        cwd: process.env.GITHUB_WORKSPACE, env, stdio: 'inherit',
      });
      child.once('error', reject);
      child.once('exit', (code, signal) => resolve({code, signal}));
    });
    await Promise.all(pending);
    if (status.code !== 0) throw Error(`Owner packaging stopped: ${JSON.stringify(status)}`);
  } finally {
    await new Promise(resolve => server.close(resolve));
    await fs.rm(socket, {force: true});
  }
}
