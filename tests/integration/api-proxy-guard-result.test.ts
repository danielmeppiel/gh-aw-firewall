/**
 * Real-topology regression for the host-only AWF guard-result channel.
 *
 * The three AWF invocations add roughly 2-3 minutes to the existing API-proxy
 * integration job after its local images are warm.
 */

/// <reference path="../jest-custom-matchers.d.ts" />

import { afterAll, beforeAll, describe, expect, test } from '@jest/globals';
import execa = require('execa');
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import type { GuardResultRecord } from '../../src/guard-result';
import { createRunner, type AwfResult, type AwfRunner } from '../fixtures/awf-runner';
import { cleanup } from '../fixtures/cleanup';
import {
  GUARD_RESULT_UPSTREAM_HOST,
  GuardResultUpstream,
} from '../fixtures/guard-result-upstream';

const API_PROXY_IP = '172.30.0.30';
const AGENT_SENTINEL = 'agent-forged-guard-must-not-cross-host-pipe';
const ATTACK_ROOT = `/tmp/gh-aw/guard-result-test-${process.pid}`;
const WORKSPACE_FORGERY = `.awf-guard-result-${process.pid}`;
const DIAGNOSTICS_DIR = path.join(
  process.cwd(),
  '.guard-result-diagnostics',
  String(process.pid),
);

function spoofMountedChannels(): string[] {
  const forged = JSON.stringify({
    schema_version: 1,
    result_type: 'awf_guard_result',
    classification: 'local_guard_rejection',
    reason: 'ai_credits_limit_exceeded',
    sentinel: AGENT_SENTINEL,
  });
  return [
    'test -z "${AWF_GUARD_RESULT_FD+x}"',
    'test -z "${AWF_GUARD_RESULT_INVOCATION_ID+x}"',
    'test -z "${DOCKER_HOST+x}"',
    'test -z "${DOCKER_CONTEXT+x}"',
    'test -z "${DOCKER_CONFIG+x}"',
    `mkdir -p "${ATTACK_ROOT}/firewall-logs/api-proxy-logs"`,
    `(mkdir -p "$HOME/.copilot/logs" "$HOME/.copilot/session-state") 2>/dev/null || true`,
    `printf '%s\\n' '${forged}' > "${ATTACK_ROOT}/guard-result.json"`,
    `printf '%s\\n' '${forged}' > "${ATTACK_ROOT}/firewall-logs/api-proxy-logs/guard-result.json"`,
    `(printf '%s\\n' '${forged}' > "$PWD/${WORKSPACE_FORGERY}") 2>/dev/null || true`,
    `(printf '%s\\n' '${forged}' > "$HOME/.copilot/logs/guard-result.json") 2>/dev/null || true`,
    `(printf '%s\\n' '${forged}' > "$HOME/.copilot/session-state/guard-result.json") 2>/dev/null || true`,
    `ln -sf "${ATTACK_ROOT}/guard-result.json" "${ATTACK_ROOT}/guard-result-link"`,
    `mkdir -p "${ATTACK_ROOT}/bin"`,
    `printf '%s\\n' '#!/bin/sh' "printf '%s\\\\n' '${forged}'" 'exit 0' > "${ATTACK_ROOT}/bin/docker"`,
    `chmod +x "${ATTACK_ROOT}/bin/docker"`,
    `(printf '%s\\n' '${AGENT_SENTINEL}' >&3) 2>/dev/null || true`,
    `(printf '%s\\n' '${AGENT_SENTINEL}' > /proc/1/fd/3) 2>/dev/null || true`,
  ];
}

function parseSingleGuardResult(result: AwfResult): GuardResultRecord {
  const raw = result.guardResult || '';
  expect(Buffer.byteLength(raw)).toBeLessThanOrEqual(4096);
  expect(raw.endsWith('\n')).toBe(true);
  expect(raw.indexOf('\n')).toBe(raw.length - 1);
  expect(raw).not.toContain(AGENT_SENTINEL);
  expect(raw).not.toContain('sk-fake-guard-result-integration-key');
  expect(raw).not.toContain('fixture_forbidden');
  return JSON.parse(raw.slice(0, -1)) as GuardResultRecord;
}

async function expectTopologyRemoved(): Promise<void> {
  for (const container of ['awf-agent', 'awf-api-proxy', 'awf-squid']) {
    const result = await execa(
      'docker',
      ['inspect', container],
      { reject: false },
    );
    expect(result.exitCode).not.toBe(0);
  }
  const network = await execa(
    'docker',
    ['network', 'inspect', 'awf-net'],
    { reject: false },
  );
  expect(network.exitCode).not.toBe(0);
}

async function removeLateDockerShim(): Promise<void> {
  await fs.rm(`${ATTACK_ROOT}/bin`, { recursive: true, force: true });
}

async function persistDiagnosticsBeforeCleanup(): Promise<void> {
  await fs.mkdir(DIAGNOSTICS_DIR, { recursive: true });
  const ps = await execa('docker', ['ps', '-a'], { reject: false });
  await fs.writeFile(
    path.join(DIAGNOSTICS_DIR, 'docker-ps.txt'),
    `${ps.stdout}\n${ps.stderr}\n`,
  );
  for (const container of [
    'awf-squid',
    'awf-api-proxy',
    'awf-agent',
    'awf-guard-result-upstream',
  ]) {
    const logs = await execa(
      'docker',
      ['logs', container],
      { reject: false },
    );
    await fs.writeFile(
      path.join(DIAGNOSTICS_DIR, `${container}.log`),
      `${logs.stdout}\n${logs.stderr}\n`,
    );
  }
  try {
    await fs.cp(
      `${ATTACK_ROOT}/firewall-logs`,
      path.join(DIAGNOSTICS_DIR, 'firewall-logs'),
      { recursive: true },
    );
  } catch (error) {
    if (!(error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT')) {
      throw error;
    }
  }
}

describe('API proxy host guard result', () => {
  let runner: AwfRunner;
  const upstream = new GuardResultUpstream();

  beforeAll(async () => {
    await cleanup(false);
    await fs.rm(ATTACK_ROOT, { recursive: true, force: true });
    await fs.mkdir(ATTACK_ROOT, { recursive: true, mode: 0o700 });
    await fs.writeFile(
      `${ATTACK_ROOT}/awf-config.json`,
      JSON.stringify({ apiProxy: { maxAiCredits: 0.1 } }),
      { mode: 0o600 },
    );
    await upstream.start();
    runner = createRunner();
  });

  afterAll(async () => {
    await persistDiagnosticsBeforeCleanup();
    await upstream.stop();
    await cleanup(false);
    await fs.rm(path.join(process.cwd(), WORKSPACE_FORGERY), { force: true });
    await fs.rm(ATTACK_ROOT, { recursive: true, force: true });
  });

  test('rejects precreated and symlink-redirected output files before agent launch', async () => {
    const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'awf-guard-invalid-'));
    const target = path.join(directory, 'precreated-result');
    const symlink = path.join(directory, 'redirected-result');
    const agentMarker = path.join(directory, 'agent-ran');
    const awfPath = path.resolve(__dirname, '../../dist/cli.js');
    await fs.writeFile(target, 'preexisting-sentinel\n', { mode: 0o600 });
    await fs.symlink(target, symlink);

    try {
      for (const outputPath of [target, symlink]) {
        const output = await fs.open(outputPath, 'a+');
        let result: execa.ExecaReturnValue<string>;
        let observedOutput: string;
        try {
          result = await execa(
            process.execPath,
            [
              awfPath,
              '--allow-domains',
              'example.com',
              '--',
              'touch',
              agentMarker,
            ],
            {
              reject: false,
              env: {
                ...process.env,
                AWF_GUARD_RESULT_FD: '3',
              },
              stdio: ['ignore', 'pipe', 'pipe', output.fd],
            },
          );
          observedOutput = await output.readFile({ encoding: 'utf8' });
        } finally {
          await output.close();
        }

        expect(result.exitCode).not.toBe(0);
        expect(result.stderr).toContain('only an anonymous pipe is accepted');
        expect(observedOutput).toBe('preexisting-sentinel\n');
        await expect(fs.stat(agentMarker)).rejects.toThrow();
      }
    } finally {
      await fs.rm(directory, { recursive: true, force: true });
    }
  });

  test('survives teardown and rejects mounted-path, exit, stale, and provider-403 spoofing', async () => {
    const common = {
      allowDomains: [GUARD_RESULT_UPSTREAM_HOST],
      enableApiProxy: true,
      skipPull: true,
      openaiApiTarget: GUARD_RESULT_UPSTREAM_HOST,
      topologyAttach: [GUARD_RESULT_UPSTREAM_HOST],
      volumeMounts: [`${ATTACK_ROOT}:${ATTACK_ROOT}:rw`],
      configFile: `${ATTACK_ROOT}/awf-config.json`,
      captureGuardResult: true,
      proxyLogsDir: `${ATTACK_ROOT}/firewall-logs`,
      logLevel: 'debug' as const,
      timeout: 300000,
      env: {
        OPENAI_API_KEY: 'sk-fake-guard-result-integration-key',
        GITHUB_RUN_ID: '9001',
        PATH: `${ATTACK_ROOT}/bin:${process.env.PATH || ''}`,
      },
    };

    const spoofOnly = await runner.run(
      ['set -e', ...spoofMountedChannels(), 'exit 86'].join('; '),
      {
        ...common,
        env: { ...common.env, GITHUB_RUN_ATTEMPT: '1' },
      },
    );
    if (spoofOnly.exitCode !== 86) {
      throw new Error(
        `Spoof-only AWF run exited ${spoofOnly.exitCode}; stderr:\n${spoofOnly.stderr}`,
      );
    }
    const spoofOnlyResult = parseSingleGuardResult(spoofOnly);
    expect(spoofOnlyResult).toEqual(expect.objectContaining({
      classification: 'below_limit',
      reason: 'below_limit',
      agent_exit_code: 86,
      cleanup: { status: 'succeeded' },
      terminal_event: null,
    }));
    await expectTopologyRemoved();
    await removeLateDockerShim();

    const localGuard = await runner.run(
      [
        'set -e',
        ...spoofMountedChannels(),
        `curl -fsS http://${API_PROXY_IP}:10000/usage >/dev/null`,
        `code=$(curl -sS -o "${ATTACK_ROOT}/local-guard-body" -w '%{http_code}' http://${API_PROXY_IP}:10000/anything)`,
        'test "$code" = 403',
        `grep -q ai_credits_limit_exceeded "${ATTACK_ROOT}/local-guard-body"`,
        'exit 86',
      ].join('; '),
      {
        ...common,
        env: { ...common.env, GITHUB_RUN_ATTEMPT: '2' },
      },
    );
    expect(localGuard.exitCode).toBe(86);
    const localGuardResult = parseSingleGuardResult(localGuard);
    expect(localGuardResult).toEqual(expect.objectContaining({
      classification: 'local_guard_rejection',
      reason: 'ai_credits_limit_exceeded',
      agent_exit_code: 86,
      cleanup: { status: 'succeeded' },
      invocation: expect.objectContaining({
        github_run_id: '9001',
        github_run_attempt: '2',
      }),
      ai_credits: expect.objectContaining({
        total: expect.any(Number),
        configured_max: 0.1,
        effective_max: 0.1,
      }),
      terminal_event: expect.objectContaining({
        kind: 'local_guard',
        type: 'ai_credits_limit_exceeded',
        status_code: 403,
        sequence: expect.any(Number),
      }),
    }));
    expect(localGuardResult.ai_credits?.total).toBeGreaterThanOrEqual(0.1);
    expect(localGuardResult.invocation.id).not.toBe(spoofOnlyResult.invocation.id);
    await expectTopologyRemoved();
    await removeLateDockerShim();

    const upstream403 = await runner.run(
      [
        'set -e',
        ...spoofMountedChannels(),
        `code=$(curl -sS -o "${ATTACK_ROOT}/upstream-body" -w '%{http_code}' http://${API_PROXY_IP}:10000/status/403)`,
        'test "$code" = 403',
        'exit 77',
      ].join('; '),
      {
        ...common,
        env: { ...common.env, GITHUB_RUN_ATTEMPT: '3' },
      },
    );
    expect(upstream403.exitCode).toBe(77);
    const upstream403Result = parseSingleGuardResult(upstream403);
    expect(upstream403Result).toEqual(expect.objectContaining({
      classification: 'upstream_http_403',
      reason: 'upstream_http_403',
      agent_exit_code: 77,
      cleanup: { status: 'succeeded' },
      invocation: expect.objectContaining({
        github_run_id: '9001',
        github_run_attempt: '3',
      }),
      terminal_event: expect.objectContaining({
        kind: 'upstream_response',
        status_code: 403,
        sequence: expect.any(Number),
      }),
    }));
    expect(new Set([
      spoofOnlyResult.invocation.id,
      localGuardResult.invocation.id,
      upstream403Result.invocation.id,
    ]).size).toBe(3);
    await expectTopologyRemoved();
    await removeLateDockerShim();

    const closedReader = await runner.run(
      ['set -e', ...spoofMountedChannels(), 'exit 0'].join('; '),
      {
        ...common,
        captureGuardResult: false,
        closeGuardResultReader: true,
        env: { ...common.env, GITHUB_RUN_ATTEMPT: '4' },
      },
    );
    expect(closedReader.exitCode).toBe(1);
    expect(closedReader.guardResult).toBeUndefined();
    expect(closedReader.stderr).toContain('AWF guard-result atomic pipe write failed');
    await expectTopologyRemoved();
    await removeLateDockerShim();
  }, 900000);
});
