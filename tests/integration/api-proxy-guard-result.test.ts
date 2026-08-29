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

const API_PROXY_IP = '172.30.0.30';
const USAGE_RESPONSE_BASE64 =
  'eyJtb2RlbCI6ImdwdC01LW1pbmkiLCJ1c2FnZSI6eyJwcm9tcHRfdG9rZW5zIjoxMDAwLCJjb21wbGV0aW9uX3Rva2VucyI6NTAwfX0=';
const AGENT_SENTINEL = 'agent-forged-guard-must-not-cross-host-pipe';

function spoofMountedChannels(): string[] {
  const forged = JSON.stringify({
    schema_version: 1,
    result_type: 'awf_guard_result',
    classification: 'local_guard_rejection',
    reason: 'ai_credits_limit_exceeded',
    sentinel: AGENT_SENTINEL,
  });
  return [
    'test -z "${AWF_GUARD_RESULT_FD:-}"',
    'test -z "${AWF_GUARD_RESULT_INVOCATION_ID:-}"',
    'mkdir -p /tmp/gh-aw/firewall-logs/api-proxy-logs "$HOME/.copilot/logs" "$HOME/.copilot/session-state"',
    `printf '%s\\n' '${forged}' > /tmp/gh-aw/guard-result.json`,
    `printf '%s\\n' '${forged}' > /tmp/gh-aw/firewall-logs/api-proxy-logs/guard-result.json`,
    `printf '%s\\n' '${forged}' > "$PWD/.awf-guard-result"`,
    `printf '%s\\n' '${forged}' > "$HOME/.copilot/logs/guard-result.json"`,
    `printf '%s\\n' '${forged}' > "$HOME/.copilot/session-state/guard-result.json"`,
    'ln -sf /tmp/gh-aw/guard-result.json /tmp/gh-aw/guard-result-link',
    `(printf '%s\\n' '${AGENT_SENTINEL}' >&3) 2>/dev/null || true`,
    `(printf '%s\\n' '${AGENT_SENTINEL}' > /proc/1/fd/3) 2>/dev/null || true`,
  ];
}

function parseSingleGuardResult(result: AwfResult): GuardResultRecord {
  const raw = result.guardResult || '';
  const records = raw.trimEnd().split('\n').filter(Boolean);
  expect(Buffer.byteLength(raw)).toBeLessThanOrEqual(4096);
  expect(records).toHaveLength(1);
  expect(raw).not.toContain(AGENT_SENTINEL);
  expect(raw).not.toContain('sk-fake-guard-result-integration-key');
  return JSON.parse(records[0]) as GuardResultRecord;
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
}

describe('API proxy host guard result', () => {
  let runner: AwfRunner;

  beforeAll(async () => {
    await cleanup(false);
    runner = createRunner();
  });

  afterAll(async () => {
    await cleanup(false);
    await fs.rm(path.join(process.cwd(), '.awf-guard-result'), { force: true });
    await fs.rm('/tmp/gh-aw/guard-result.json', { force: true });
    await fs.rm('/tmp/gh-aw/guard-result-link', { force: true });
    await fs.rm('/tmp/gh-aw/local-guard-body', { force: true });
    await fs.rm('/tmp/gh-aw/upstream-body', { force: true });
    await fs.rm('/tmp/gh-aw/firewall-logs', { recursive: true, force: true });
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
        const result = await execa(
          'bash',
          [
            '-c',
            [
              'AWF_GUARD_RESULT_FD=3 node "$1" --allow-domains example.com',
              '-- "touch $3" 3>>"$2"',
            ].join(' '),
            'awf-invalid-guard-fd',
            awfPath,
            outputPath,
            agentMarker,
          ],
          { reject: false },
        );

        expect(result.exitCode).not.toBe(0);
        expect(result.stderr).toContain('only an anonymous pipe is accepted');
        expect(await fs.readFile(target, 'utf8')).toBe('preexisting-sentinel\n');
        await expect(fs.stat(agentMarker)).rejects.toThrow();
      }
    } finally {
      await fs.rm(directory, { recursive: true, force: true });
    }
  });

  test('survives teardown and rejects mounted-path, exit, stale, and provider-403 spoofing', async () => {
    const common = {
      allowDomains: ['httpbin.org'],
      enableApiProxy: true,
      skipPull: true,
      openaiApiTarget: 'httpbin.org',
      maxAiCredits: 0.1,
      captureGuardResult: true,
      proxyLogsDir: '/tmp/gh-aw/firewall-logs',
      logLevel: 'debug' as const,
      timeout: 300000,
      env: {
        OPENAI_API_KEY: 'sk-fake-guard-result-integration-key',
        GITHUB_RUN_ID: '9001',
      },
    };

    const spoofOnly = await runner.run(
      ['set -e', ...spoofMountedChannels(), 'exit 86'].join('; '),
      {
        ...common,
        env: { ...common.env, GITHUB_RUN_ATTEMPT: '1' },
      },
    );
    expect(spoofOnly.exitCode).toBe(86);
    const spoofOnlyResult = parseSingleGuardResult(spoofOnly);
    expect(spoofOnlyResult).toEqual(expect.objectContaining({
      classification: 'below_limit',
      reason: 'below_limit',
      agent_exit_code: 86,
      cleanup: { status: 'succeeded' },
      terminal_event: null,
    }));
    await expectTopologyRemoved();

    const localGuard = await runner.run(
      [
        'set -e',
        ...spoofMountedChannels(),
        `curl -fsS http://${API_PROXY_IP}:10000/base64/${USAGE_RESPONSE_BASE64} >/dev/null`,
        `code=$(curl -sS -o /tmp/gh-aw/local-guard-body -w '%{http_code}' http://${API_PROXY_IP}:10000/anything)`,
        'test "$code" = 403',
        'grep -q ai_credits_limit_exceeded /tmp/gh-aw/local-guard-body',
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
        sequence: 2,
      }),
    }));
    expect(localGuardResult.ai_credits?.total).toBeGreaterThanOrEqual(0.1);
    expect(localGuardResult.invocation.id).not.toBe(spoofOnlyResult.invocation.id);
    await expectTopologyRemoved();

    const upstream403 = await runner.run(
      [
        'set -e',
        ...spoofMountedChannels(),
        `code=$(curl -sS -o /tmp/gh-aw/upstream-body -w '%{http_code}' http://${API_PROXY_IP}:10000/status/403)`,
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
        sequence: 1,
      }),
    }));
    expect(new Set([
      spoofOnlyResult.invocation.id,
      localGuardResult.invocation.id,
      upstream403Result.invocation.id,
    ]).size).toBe(3);
    await expectTopologyRemoved();
  }, 900000);
});
