import { EventEmitter } from 'events';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  assertGuardResultTrustBoundary,
  buildTrustedDockerEnvironment,
  createGuardResultControlDirectory,
  createGuardResultReporter,
  createGuardResultSinkFromEnvironment,
  GUARD_RESULT_FD_ENV,
  GuardResultReporter,
  guardResultTestHelpers,
  parseGuardResultDockerHost,
  resolveTrustedDockerHost,
  resolveTrustedDockerExecutable,
  readApiProxyReflect,
  type GuardResultRecord,
  type GuardResultSink,
  validateAnonymousPipeFd,
} from './guard-result';
import type { WrapperConfig } from './types';
import { mockExecaFn } from './test-helpers/mock-execa.test-utils';

// eslint-disable-next-line @typescript-eslint/no-require-imports
jest.mock('execa', () => require('./test-helpers/mock-execa.test-utils').execaMockFactory());

const NOW = new Date('2026-08-28T12:00:00.000Z');
const INVOCATION_ID = '123e4567-e89b-42d3-a456-426614174000';
const PROXY_ID = '223e4567-e89b-42d3-a456-426614174000';
const LOCAL_EVENT_ID = '323e4567-e89b-42d3-a456-426614174000';
const UPSTREAM_EVENT_ID = '423e4567-e89b-42d3-a456-426614174000';
const SUCCESS_EVENT_ID = '523e4567-e89b-42d3-a456-426614174000';

class MemorySink implements GuardResultSink {
  readonly records: GuardResultRecord[] = [];
  closedWithoutResult = false;

  constructor(readonly invocationId = INVOCATION_ID) {}

  async ready(): Promise<void> {}

  async emit(record: GuardResultRecord): Promise<void> {
    this.records.push(record);
  }

  async closeWithoutResult(): Promise<void> {
    this.closedWithoutResult = true;
  }
}

function minimalResultRecord(): GuardResultRecord {
  return {
    schema_version: 1,
    result_type: 'awf_guard_result',
    classification: 'below_limit',
    reason: 'below_limit',
    invocation: {
      id: INVOCATION_ID,
      github_run_id: null,
      github_run_attempt: null,
    },
    agent_exit_code: 1,
    cleanup: { status: 'succeeded' },
    captured_at: NOW.toISOString(),
    emitted_at: NOW.toISOString(),
    proxy: null,
    ai_credits: null,
    terminal_event: null,
    local_guard_rejections: 0,
    upstream_http_403: { count: 0, last: null },
  };
}

function config(overrides: Partial<WrapperConfig> = {}): WrapperConfig {
  return {
    allowedDomains: [],
    workDir: '/tmp/awf-test',
    enableApiProxy: true,
    maxAiCredits: 1,
    ...overrides,
  } as WrapperConfig;
}

function localCreditEvent(sequence = 1, total = 1.25) {
  return {
    event_id: LOCAL_EVENT_ID,
    sequence,
    occurred_at: '2026-08-28T11:59:55.000Z',
    kind: 'local_guard',
    type: 'ai_credits_limit_exceeded',
    status_code: 403,
    provider: 'copilot',
    request_id: 'client-request-id',
    total_ai_credits: total,
    max_ai_credits: 1,
    hard_cap: false,
  };
}

function upstreamEvent(
  statusCode = 403,
  sequence = 1,
  eventId = UPSTREAM_EVENT_ID,
) {
  return {
    event_id: eventId,
    sequence,
    occurred_at: '2026-08-28T11:59:56.000Z',
    kind: 'upstream_response',
    status_code: statusCode,
    provider: 'copilot',
    request_id: 'upstream-request-id',
  };
}

function localResponseEvent(sequence = 2) {
  return {
    event_id: SUCCESS_EVENT_ID,
    sequence,
    occurred_at: '2026-08-28T11:59:57.000Z',
    kind: 'local_response',
    type: 'rate_limited',
    status_code: 429,
    provider: 'copilot',
    request_id: 'rate-limited-request',
  };
}

interface ReflectOptions {
  invocationId?: string;
  githubRunId?: string | null;
  githubRunAttempt?: string | null;
  snapshotAt?: string;
  total?: number;
  configuredMax?: number | null;
  effectiveMax?: number;
  requestGeneration?: number;
  activeRequests?: number;
  terminal?: ReturnType<typeof localCreditEvent>
    | ReturnType<typeof localResponseEvent>
    | ReturnType<typeof upstreamEvent>
    | null;
  localEvent?: ReturnType<typeof localCreditEvent> | null;
  lastAiCreditsEvent?: ReturnType<typeof localCreditEvent> | null;
  upstream403Event?: ReturnType<typeof upstreamEvent> | null;
}

function reflectJson(options: ReflectOptions = {}): string {
  const localEvent = options.localEvent ?? (
    options.terminal?.kind === 'local_guard'
      ? options.terminal as ReturnType<typeof localCreditEvent>
      : null
  );
  const upstream403Event = options.upstream403Event ?? (
    options.terminal?.kind === 'upstream_response' && options.terminal.status_code === 403
      ? options.terminal as ReturnType<typeof upstreamEvent>
      : null
  );
  const lastAiCreditsEvent = options.lastAiCreditsEvent === undefined
    ? (localEvent?.type === 'ai_credits_limit_exceeded' ? localEvent : null)
    : options.lastAiCreditsEvent;
  const configuredMax = options.configuredMax === undefined ? 1 : options.configuredMax;
  const effectiveMax = options.effectiveMax
    ?? Math.min(configuredMax ?? 10_000, 10_000);
  return JSON.stringify({
    endpoints: [],
    ai_credits: {
      total: options.total ?? (localEvent?.total_ai_credits || 0.25),
      configured_max: configuredMax,
      effective_max: effectiveMax,
      hard_cap: 10_000,
      by_model: {},
    },
    guard_result: {
      schema_version: 1,
      invocation: {
        id: options.invocationId ?? INVOCATION_ID,
        github_run_id: options.githubRunId ?? '100',
        github_run_attempt: options.githubRunAttempt ?? '1',
      },
      proxy: {
        instance_id: PROXY_ID,
        started_at: '2026-08-28T11:00:00.000Z',
        version: '0.23.1-test',
      },
      requests: {
        generation: options.requestGeneration
          ?? (options.terminal ? 1 : 0),
        active: options.activeRequests ?? 0,
      },
      snapshot_at: options.snapshotAt ?? NOW.toISOString(),
      last_terminal_event: options.terminal ?? null,
      local_guard_rejections: {
        count: localEvent ? 1 : 0,
        by_type: localEvent ? { [localEvent.type]: 1 } : {},
        last: localEvent,
        last_ai_credits_limit_exceeded: lastAiCreditsEvent,
      },
      upstream_http_403: {
        count: upstream403Event ? 1 : 0,
        last: upstream403Event,
      },
    },
  });
}

function reflectWithSchemaVersion(schemaVersion: number): string {
  const reflect = JSON.parse(reflectJson()) as {
    guard_result: Record<string, unknown>;
  };
  reflect.guard_result.schema_version = schemaVersion;
  return JSON.stringify(reflect);
}

interface MutableReflectDocument {
  ai_credits: Record<string, unknown>;
  guard_result: {
    invocation: Record<string, unknown>;
    proxy: Record<string, unknown>;
    requests: Record<string, unknown>;
    last_terminal_event: unknown;
    local_guard_rejections: {
      count: unknown;
      by_type: Record<string, unknown>;
      last: unknown;
      last_ai_credits_limit_exceeded: unknown;
    };
    upstream_http_403: {
      count: unknown;
      last: unknown;
    };
    snapshot_at: unknown;
  };
}

function mutateReflect(
  raw: string,
  mutate: (document: MutableReflectDocument) => void,
): string {
  const document = JSON.parse(raw) as MutableReflectDocument;
  mutate(document);
  return JSON.stringify(document);
}

function reporter(
  sink: MemorySink,
  rawReflect: string | Promise<string>,
  configOverrides: Partial<WrapperConfig> = {},
  environment: NodeJS.ProcessEnv = {
    GITHUB_RUN_ID: '100',
    GITHUB_RUN_ATTEMPT: '1',
  },
): GuardResultReporter {
  return new GuardResultReporter(
    config(configOverrides),
    sink,
    environment,
    {
      now: () => NOW,
      resolveDockerExecutable: () => '/usr/bin/docker',
      resolveDockerHost: () => 'unix:///run/docker.sock',
      createControlDirectory: () => '/secure/guard-control',
      readProxyReflect: async () => rawReflect,
      verifyContainersRemoved: async () => true,
    },
  );
}

describe('GuardResultReporter', () => {
  it('classifies the terminal local guard despite an unrelated prior upstream 403', async () => {
    const sink = new MemorySink();
    const prior403 = upstreamEvent(403, 1);
    const terminalGuard = localCreditEvent(2);
    const instance = reporter(sink, reflectJson({
      terminal: terminalGuard,
      localEvent: terminalGuard,
      upstream403Event: prior403,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records).toHaveLength(1);
    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'local_guard_rejection',
      reason: 'ai_credits_limit_exceeded',
      agent_exit_code: 1,
      cleanup: { status: 'succeeded' },
      terminal_event: expect.objectContaining({
        event_id: LOCAL_EVENT_ID,
        sequence: 2,
      }),
    }));
    expect(sink.records[0].upstream_http_403).toEqual(expect.objectContaining({
      count: 1,
    }));
  });

  it('classifies a terminal genuine upstream 403 even when credits exceed max', async () => {
    const sink = new MemorySink();
    const upstream403 = upstreamEvent();
    const instance = reporter(sink, reflectJson({
      terminal: upstream403,
      upstream403Event: upstream403,
      total: 2,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 77);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'upstream_http_403',
      reason: 'upstream_http_403',
      terminal_event: expect.objectContaining({
        kind: 'upstream_response',
        status_code: 403,
      }),
    }));
  });

  it('classifies the absolute hard-cap guard without a configured maximum', async () => {
    const hardCapEvent = {
      ...localCreditEvent(1, 10_000),
      max_ai_credits: 10_000,
      hard_cap: true,
    };
    const sink = new MemorySink();
    const instance = reporter(
      sink,
      reflectJson({
        terminal: hardCapEvent,
        localEvent: hardCapEvent,
        total: 10_000,
        configuredMax: null,
        effectiveMax: 10_000,
      }),
      { maxAiCredits: undefined },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'local_guard_rejection',
      reason: 'ai_credits_limit_exceeded',
      ai_credits: expect.objectContaining({
        configured_max: null,
        effective_max: 10_000,
        hard_cap: 10_000,
      }),
      terminal_event: expect.objectContaining({
        hard_cap: true,
      }),
    }));
  });

  it('does not authorize a reserved exit or forged mounted-file content', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({ total: 0.2 }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 86);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'below_limit',
      reason: 'below_limit',
      agent_exit_code: 86,
      terminal_event: null,
    }));
    expect(JSON.stringify(sink.records[0])).not.toContain('agent-forged-guard');
  });

  it('reports a terminal non-credit local guard as indeterminate', async () => {
    const otherGuard = {
      ...localCreditEvent(),
      type: 'max_cache_misses_exceeded',
    };
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({
      terminal: otherGuard,
      localEvent: otherGuard,
      lastAiCreditsEvent: null,
      total: 0.25,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'other_local_guard',
    }));
  });

  it('fails closed when the threshold is reached without a terminal guard decision', async () => {
    const priorGuard = localCreditEvent(1, 1.25);
    const laterSuccess = upstreamEvent(200, 2, SUCCESS_EVENT_ID);
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({
      terminal: laterSuccess,
      localEvent: priorGuard,
      total: 1.5,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'threshold_reached_without_rejection',
    }));
  });

  it('does not authorize a stale credit guard after a later local rate limit', async () => {
    const priorGuard = localCreditEvent(1, 1.25);
    const laterRateLimit = localResponseEvent(2);
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({
      terminal: laterRateLimit,
      localEvent: priorGuard,
      lastAiCreditsEvent: priorGuard,
      total: 1.25,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 86);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'local_proxy_response',
      terminal_event: expect.objectContaining({
        kind: 'local_response',
        type: 'rate_limited',
      }),
    }));
  });

  it.each([
    ['missing guard state', JSON.stringify({ ai_credits: {} }), 'missing_proxy_state'],
    ['malformed JSON', '{not-json', 'malformed_proxy_reflect'],
    ['non-object JSON', '[]', 'malformed_proxy_reflect'],
    [
      'unsupported schema',
      reflectWithSchemaVersion(2),
      'malformed_proxy_reflect',
    ],
    ['stale invocation', reflectJson({ invocationId: PROXY_ID }), 'stale_proxy_reflect'],
    [
      'stale timestamp',
      reflectJson({ snapshotAt: '2026-08-28T11:00:00.000Z' }),
      'stale_proxy_reflect',
    ],
  ])('fails closed for %s', async (_name, raw, expectedReason) => {
    const sink = new MemorySink();
    const instance = reporter(sink, raw);

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: expectedReason,
      proxy: null,
    }));
  });

  it('rejects malformed event correlation and authoritative credit relationships', async () => {
    const terminalCredit = localCreditEvent(2);
    const terminalUpstream403 = upstreamEvent(403, 2);
    const malformedReflects = [
      mutateReflect(
        reflectJson({ terminal: upstreamEvent(200) }),
        (document) => {
          (document.guard_result.last_terminal_event as Record<string, unknown>).occurred_at =
            'not-a-timestamp';
        },
      ),
      mutateReflect(
        reflectJson({ terminal: localResponseEvent() }),
        (document) => {
          delete (document.guard_result.last_terminal_event as Record<string, unknown>).type;
        },
      ),
      mutateReflect(
        reflectJson({ terminal: terminalCredit, localEvent: terminalCredit }),
        (document) => {
          (document.guard_result.last_terminal_event as Record<string, unknown>).hard_cap =
            'not-boolean';
        },
      ),
      mutateReflect(reflectJson(), (document) => {
        document.guard_result.local_guard_rejections.by_type = { malformed: -1 };
      }),
      mutateReflect(reflectJson(), (document) => {
        document.guard_result.local_guard_rejections.by_type = { mismatched: 1 };
      }),
      mutateReflect(reflectJson(), (document) => {
        document.guard_result.proxy.started_at = '2026-08-28T12:00:01.000Z';
      }),
      mutateReflect(
        reflectJson({ terminal: terminalCredit, localEvent: terminalCredit }),
        (document) => {
          (document.guard_result.local_guard_rejections.last as Record<string, unknown>).event_id =
            UPSTREAM_EVENT_ID;
        },
      ),
      mutateReflect(
        reflectJson({ terminal: terminalCredit, localEvent: terminalCredit }),
        (document) => {
          document.guard_result.local_guard_rejections.last_ai_credits_limit_exceeded = null;
        },
      ),
      mutateReflect(
        reflectJson({
          terminal: terminalUpstream403,
          upstream403Event: terminalUpstream403,
        }),
        (document) => {
          (document.guard_result.upstream_http_403.last as Record<string, unknown>).event_id =
            SUCCESS_EVENT_ID;
        },
      ),
      reflectJson({
        terminal: upstreamEvent(200, 1, SUCCESS_EVENT_ID),
        localEvent: localCreditEvent(2),
      }),
      reflectJson({
        terminal: upstreamEvent(200, 2, SUCCESS_EVENT_ID),
        localEvent: null,
        lastAiCreditsEvent: localCreditEvent(1),
      }),
      reflectJson({
        terminal: upstreamEvent(200, 2, SUCCESS_EVENT_ID),
        localEvent: localCreditEvent(1, 0.5),
        total: 0.5,
      }),
    ];

    for (const raw of malformedReflects) {
      const sink = new MemorySink();
      const instance = reporter(sink, raw);
      await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
      await instance.emitAfterCleanup();
      expect(sink.records[0]).toEqual(expect.objectContaining({
        classification: 'indeterminate',
        reason: 'malformed_proxy_reflect',
      }));
    }
  });

  it('rejects an authoritative effective limit that differs from configuration', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({ effectiveMax: 2 }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0].reason).toBe('stale_proxy_reflect');
  });

  it('distinguishes proxy startup failure from post-run unavailability', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, Promise.reject(new Error('container missing')));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'startup_failure');
    await instance.emitFailure();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'proxy_startup_failure',
      agent_exit_code: null,
    }));
  });

  it('reports post-agent reflect unavailability separately from startup failure', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, Promise.reject(new Error('reflect closed')));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'proxy_reflect_unavailable',
      agent_exit_code: 1,
    }));
  });

  it('waits for proxy request quiescence before accepting terminal evidence', async () => {
    const sink = new MemorySink();
    const terminalGuard = localCreditEvent();
    const readProxyReflect = jest.fn()
      .mockResolvedValueOnce(reflectJson({
        terminal: terminalGuard,
        localEvent: terminalGuard,
        requestGeneration: 2,
        activeRequests: 1,
      }))
      .mockResolvedValueOnce(reflectJson({
        terminal: terminalGuard,
        localEvent: terminalGuard,
        requestGeneration: 2,
        activeRequests: 0,
      }))
      .mockResolvedValueOnce(reflectJson({
        terminal: terminalGuard,
        localEvent: terminalGuard,
        requestGeneration: 2,
        activeRequests: 0,
      }));
    const instance = new GuardResultReporter(
      config(),
      sink,
      {},
      {
        now: () => NOW,
        resolveDockerExecutable: () => '/usr/bin/docker',
        resolveDockerHost: () => 'unix:///run/docker.sock',
        createControlDirectory: () => '/secure/guard-control',
        readProxyReflect,
        verifyContainersRemoved: async () => true,
      },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(readProxyReflect).toHaveBeenCalledTimes(3);
    expect(sink.records[0].classification).toBe('local_guard_rejection');
  });

  it('requires two matching zero-active snapshots before capture', async () => {
    const sink = new MemorySink();
    const readProxyReflect = jest.fn()
      .mockResolvedValueOnce(reflectJson({ requestGeneration: 1 }))
      .mockResolvedValueOnce(reflectJson({ requestGeneration: 2 }))
      .mockResolvedValueOnce(reflectJson({ requestGeneration: 2 }));
    const instance = new GuardResultReporter(
      config(),
      sink,
      {},
      {
        now: () => NOW,
        resolveDockerExecutable: () => '/usr/bin/docker',
        resolveDockerHost: () => 'unix:///run/docker.sock',
        createControlDirectory: () => '/secure/guard-control',
        readProxyReflect,
        verifyContainersRemoved: async () => true,
      },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(readProxyReflect).toHaveBeenCalledTimes(3);
    expect(sink.records[0].classification).toBe('below_limit');
  });

  it('retains authentic evidence while marking cleanup failure', async () => {
    const sink = new MemorySink();
    const terminalGuard = localCreditEvent();
    const instance = reporter(sink, reflectJson({
      terminal: terminalGuard,
      localEvent: terminalGuard,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    instance.markCleanupFailed();
    await instance.emitFailure();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'local_guard_rejection',
      reason: 'ai_credits_limit_exceeded',
      cleanup: { status: 'failed' },
    }));
  });

  it('marks cleanup failed when pinned-Docker verification finds residue', async () => {
    const sink = new MemorySink();
    const terminalGuard = localCreditEvent();
    const instance = new GuardResultReporter(
      config(),
      sink,
      {},
      {
        now: () => NOW,
        resolveDockerExecutable: () => '/usr/bin/docker',
        resolveDockerHost: () => 'unix:///run/docker.sock',
        createControlDirectory: () => '/secure/guard-control',
        readProxyReflect: async () => reflectJson({
          terminal: terminalGuard,
          localEvent: terminalGuard,
        }),
        verifyContainersRemoved: async () => false,
      },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await expect(instance.verifyAfterCleanup()).rejects.toThrow(
      'cleanup did not remove all guarded containers',
    );
    await instance.emitFailure();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'local_guard_rejection',
      cleanup: { status: 'failed' },
    }));
  });

  it('marks intentionally preserved containers as skipped rather than cleaned up', async () => {
    const sink = new MemorySink();
    const instance = reporter(
      sink,
      reflectJson({ total: 0.25 }),
      { keepContainers: true },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.verifyAfterCleanup();
    await instance.emitAfterCleanup();

    expect(sink.records[0].cleanup).toEqual({ status: 'skipped' });
  });

  it('treats run and attempt IDs as telemetry rather than authorization', async () => {
    const terminalGuard = localCreditEvent();
    const sink = new MemorySink();
    const instance = reporter(
      sink,
      reflectJson({
        terminal: terminalGuard,
        localEvent: terminalGuard,
        githubRunId: 'different-run-telemetry',
        githubRunAttempt: '99',
      }),
      {},
      {
        GITHUB_RUN_ID: '100',
        GITHUB_RUN_ATTEMPT: '2',
      },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0].classification).toBe('local_guard_rejection');
    expect(sink.records[0].invocation).toEqual({
      id: INVOCATION_ID,
      github_run_id: '100',
      github_run_attempt: '2',
    });
  });

  it('isolates concurrent attempts with distinct invocation bindings', async () => {
    const firstSink = new MemorySink(INVOCATION_ID);
    const secondId = '623e4567-e89b-42d3-a456-426614174000';
    const secondSink = new MemorySink(secondId);
    const first = reporter(firstSink, reflectJson());
    const second = reporter(secondSink, reflectJson());

    await Promise.all([
      first.captureBeforeCleanup('/tmp/awf-first', 'post_agent', 1),
      second.captureBeforeCleanup('/tmp/awf-second', 'post_agent', 1),
    ]);
    await Promise.all([first.emitAfterCleanup(), second.emitAfterCleanup()]);

    expect(firstSink.records[0].classification).toBe('below_limit');
    expect(secondSink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'stale_proxy_reflect',
    }));
  });

  it('reports an explicitly disabled proxy without changing the normal exit', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson(), {
      enableApiProxy: false,
      maxAiCredits: undefined,
    });

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 42);
    await instance.emitAfterCleanup();

    expect(sink.records[0]).toEqual(expect.objectContaining({
      classification: 'indeterminate',
      reason: 'api_proxy_disabled',
      agent_exit_code: 42,
    }));
  });

  it('fails closed when proxy state never becomes stable', async () => {
    const sink = new MemorySink();
    let generation = 0;
    const readProxyReflect = jest.fn(async () =>
      reflectJson({ requestGeneration: ++generation }));
    const instance = new GuardResultReporter(
      config(),
      sink,
      {},
      {
        now: () => NOW,
        resolveDockerExecutable: () => '/usr/bin/docker',
        resolveDockerHost: () => 'unix:///run/docker.sock',
        createControlDirectory: () => '/secure/guard-control',
        readProxyReflect,
        verifyContainersRemoved: async () => true,
      },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(readProxyReflect.mock.calls.length).toBeGreaterThan(2);
    expect(sink.records[0].reason).toBe('proxy_state_unstable');
  });

  it('requires the local credit rejection to correspond to an agent failure', async () => {
    const terminal = localCreditEvent();
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson({
      terminal,
      localEvent: terminal,
    }));

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 0);
    await instance.emitAfterCleanup();

    expect(sink.records[0].reason).toBe('guard_rejection_without_agent_failure');
  });

  it('reports an unconfigured limit when no terminal rejection exists', async () => {
    const sink = new MemorySink();
    const instance = reporter(
      sink,
      reflectJson({
        configuredMax: null,
        effectiveMax: 10_000,
        total: 0.25,
      }),
      { maxAiCredits: undefined },
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 1);
    await instance.emitAfterCleanup();

    expect(sink.records[0].classification).toBe('limit_not_configured');
  });

  it('preserves the first workflow failure and emits at most once without a capture', async () => {
    const sink = new MemorySink();
    const instance = reporter(sink, reflectJson());
    instance.markWorkflowFailure('container_startup_failure');
    instance.markWorkflowFailure();

    await instance.emitFailure();
    await instance.emitAfterCleanup();
    await instance.closeWithoutResult();

    expect(sink.records).toHaveLength(1);
    expect(sink.records[0].reason).toBe('container_startup_failure');
  });

  it('uses the backward-compatible public factory when the proxy is disabled', async () => {
    const sink = new MemorySink();
    const instance = await createGuardResultReporter(
      config({ enableApiProxy: false }),
      sink,
      {},
    );

    await instance.captureBeforeCleanup('/tmp/awf-test', 'post_agent', 9);
    await instance.emitAfterCleanup();

    expect(sink.records[0].reason).toBe('api_proxy_disabled');
  });

  it('revalidates frozen controls after stale-agent removal', async () => {
    const sink = new MemorySink();
    const controlDirectory = fs.mkdtempSync(
      path.join(os.tmpdir(), 'awf-factory-control-'),
    );
    const resolveDockerExecutable = jest.fn(() => '/usr/bin/docker');
    const resolveDockerHost = jest.fn(() => 'unix:///run/docker.sock');
    const removeStaleAgentContainers = jest.fn(async () => {});
    const assertTrustBoundary = jest.fn();
    const instance = await guardResultTestHelpers.createGuardResultReporterWithDependencies(
      config(),
      sink,
      {},
      {
        reporter: {
          now: () => NOW,
          resolveDockerExecutable,
          resolveDockerHost,
          createControlDirectory: () => controlDirectory,
          readProxyReflect: async () => reflectJson(),
          verifyContainersRemoved: async () => true,
        },
        removeStaleAgentContainers,
        buildTrustedDockerEnvironment: () => ({
          HOME: controlDirectory,
          PATH: '/usr/bin',
          DOCKER_HOST: 'unix:///run/docker.sock',
        }),
        assertGuardResultTrustBoundary: assertTrustBoundary,
        removeControlDirectory: jest.fn(),
      },
    );

    expect(removeStaleAgentContainers).toHaveBeenCalledTimes(1);
    expect(assertTrustBoundary).toHaveBeenCalledWith(config(), {});
    expect(resolveDockerExecutable).toHaveBeenCalledTimes(2);
    expect(resolveDockerHost).toHaveBeenCalledTimes(2);
    await instance.closeWithoutResult();
  });

  it('removes protected control state if Docker controls change during revalidation', async () => {
    const sink = new MemorySink();
    const removeControlDirectory = jest.fn();
    const resolveDockerExecutable = jest.fn()
      .mockReturnValueOnce('/usr/bin/docker')
      .mockReturnValueOnce('/usr/bin/replaced-docker');

    await expect(
      guardResultTestHelpers.createGuardResultReporterWithDependencies(
        config(),
        sink,
        {},
        {
          reporter: {
            now: () => NOW,
            resolveDockerExecutable,
            resolveDockerHost: () => 'unix:///run/docker.sock',
            createControlDirectory: () => '/secure/guard-control',
            readProxyReflect: async () => reflectJson(),
            verifyContainersRemoved: async () => true,
          },
          removeStaleAgentContainers: async () => {},
          buildTrustedDockerEnvironment: () => ({}),
          assertGuardResultTrustBoundary: jest.fn(),
          removeControlDirectory,
        },
      ),
    ).rejects.toThrow('Docker controls changed');
    expect(removeControlDirectory).toHaveBeenCalledWith('/secure/guard-control');
  });

  it('removes the process-exit cleanup hook when protected state is released', async () => {
    const sink = new MemorySink();
    const controlDirectory = fs.mkdtempSync(
      path.join(os.tmpdir(), 'awf-exit-control-'),
    );
    const previousListeners = new Set(process.listeners('exit'));
    const instance = new GuardResultReporter(
      config(),
      sink,
      {},
      {
        now: () => NOW,
        resolveDockerExecutable: () => '/usr/bin/docker',
        resolveDockerHost: () => 'unix:///run/docker.sock',
        createControlDirectory: () => controlDirectory,
        readProxyReflect: async () => reflectJson(),
        verifyContainersRemoved: async () => true,
      },
      {
        executable: '/usr/bin/docker',
        host: 'unix:///run/docker.sock',
        controlDirectory,
      },
    );
    const exitCleanup = process.listeners('exit')
      .find((listener) => !previousListeners.has(listener));

    expect(exitCleanup).toBeDefined();
    exitCleanup!(0);
    expect(fs.existsSync(controlDirectory)).toBe(false);
    await instance.closeWithoutResult();
    expect(process.listeners('exit')).not.toContain(exitCleanup);
  });
});

describe('anonymous guard-result FD validation', () => {
  it('is absent by default and rejects malformed supplied descriptors', () => {
    expect(createGuardResultSinkFromEnvironment({})).toBeUndefined();

    const environment: NodeJS.ProcessEnv = {
      [GUARD_RESULT_FD_ENV]: 'not-a-descriptor',
    };
    expect(() => createGuardResultSinkFromEnvironment(environment))
      .toThrow(`Invalid ${GUARD_RESULT_FD_ENV}`);
    expect(environment[GUARD_RESULT_FD_ENV]).toBeUndefined();
  });

  describe('anonymous pipe sink lifecycle', () => {
    function sinkHarness(stdinAvailable = true) {
      const writer = new EventEmitter() as EventEmitter & {
        stdout: EventEmitter;
        stdin: {
          end: jest.Mock;
          destroy: jest.Mock;
        } | null;
      };
      writer.stdout = new EventEmitter();
      writer.stdin = stdinAvailable
        ? { end: jest.fn(), destroy: jest.fn() }
        : null;
      const closeSync = jest.fn();
      const spawn = jest.fn(() => writer);
      const environment: NodeJS.ProcessEnv = {
        [GUARD_RESULT_FD_ENV]: '9',
      };
      const sink = createGuardResultSinkFromEnvironment(environment, {
        fstatSync: () => ({ isFIFO: () => true }),
        readlinkSync: () => 'pipe:[123456]',
        readFileSync: () => 'flags:\t01\n',
        closeSync,
        randomUUID: () => INVOCATION_ID,
        spawn: spawn as unknown as typeof import('child_process').spawn,
      })!;
      return { writer, closeSync, spawn, environment, sink };
    }

    it('transfers ownership, waits for readiness, and emits one record', async () => {
      const test = sinkHarness();
      expect(test.closeSync).toHaveBeenCalledWith(9);
      expect(test.environment[GUARD_RESULT_FD_ENV]).toBeUndefined();
      expect(test.spawn).toHaveBeenCalledWith(
        process.execPath,
        expect.arrayContaining(['__awf_internal_guard_result_writer_v1']),
        expect.objectContaining({
          env: {},
          stdio: ['pipe', 'pipe', 'pipe', 9],
        }),
      );

      test.writer.stdout.emit('data', Buffer.from('ready\n'));
      await expect(test.sink.ready()).resolves.toBeUndefined();
      const emitted = test.sink.emit(minimalResultRecord());
      expect(test.writer.stdin?.end).toHaveBeenCalledWith(
        Buffer.from(`${JSON.stringify(minimalResultRecord())}\n`),
      );
      test.writer.stdout.emit('data', Buffer.from('ok\n'));
      test.writer.emit('close', 0);
      await expect(emitted).resolves.toBeUndefined();
      await expect(test.sink.emit(minimalResultRecord()))
        .rejects.toThrow('already completed');
    });

    it('reports writer readiness, framing, and control-pipe failures', async () => {
      const earlyExit = sinkHarness();
      earlyExit.writer.emit('close', 74);
      await expect(earlyExit.sink.ready()).rejects.toThrow('before readiness');

      const missingInput = sinkHarness(false);
      missingInput.writer.stdout.emit('data', Buffer.from('ready\n'));
      await missingInput.sink.ready();
      await expect(missingInput.sink.emit(minimalResultRecord()))
        .rejects.toThrow('control pipe is unavailable');

      const oversized = sinkHarness();
      oversized.writer.stdout.emit('data', Buffer.from('ready\n'));
      await oversized.sink.ready();
      await expect(oversized.sink.emit({
        ...minimalResultRecord(),
        reason: 'x'.repeat(5000),
      })).rejects.toThrow('atomic pipe bound');
      expect(oversized.writer.stdin?.destroy).toHaveBeenCalled();

      const badAck = sinkHarness();
      badAck.writer.stdout.emit('data', Buffer.from('ready\n'));
      await badAck.sink.ready();
      const failed = badAck.sink.emit(minimalResultRecord());
      badAck.writer.emit('close', 1);
      await expect(failed).rejects.toThrow('atomic pipe write failed');
    });

    it('closes the writer cleanly without a result', async () => {
      const test = sinkHarness();
      test.writer.stdout.emit('data', Buffer.from('ready\n'));
      await test.sink.ready();
      const closing = test.sink.closeWithoutResult();
      expect(test.writer.stdin?.end).toHaveBeenCalledWith();
      test.writer.emit('close', 0);
      await expect(closing).resolves.toBeUndefined();
      await expect(test.sink.closeWithoutResult()).resolves.toBeUndefined();
    });
  });

  describe('Docker-backed guard lifecycle helpers', () => {
    beforeEach(() => mockExecaFn.mockReset());

    it('reads reflect through the pinned Docker executable', async () => {
      mockExecaFn.mockResolvedValueOnce({
        exitCode: 0,
        stdout: '{"guard_result":{}}',
        timedOut: false,
      } as never);

      await expect(readApiProxyReflect('/tmp/unused', '/usr/bin/docker'))
        .resolves.toBe('{"guard_result":{}}');
      expect(mockExecaFn).toHaveBeenCalledWith(
        '/usr/bin/docker',
        expect.arrayContaining(['exec', 'awf-api-proxy', 'node', '-e']),
        expect.objectContaining({ extendEnv: false, reject: false }),
      );
    });

    it('rejects unavailable and timed-out reflect reads', async () => {
      for (const result of [
        { exitCode: 1, stdout: '', timedOut: false },
        { exitCode: 0, stdout: '', timedOut: true },
      ]) {
        mockExecaFn.mockResolvedValueOnce(result as never);
        await expect(readApiProxyReflect('/tmp/unused', '/usr/bin/docker'))
          .rejects.toThrow('reflect unavailable');
      }
    });

    it('verifies all guarded containers are absent', async () => {
      mockExecaFn.mockResolvedValue({
        exitCode: 0,
        stdout: '',
      } as never);
      await expect(
        guardResultTestHelpers.verifyAwfContainersRemoved('/usr/bin/docker'),
      ).resolves.toBe(true);
      expect(mockExecaFn).toHaveBeenCalledTimes(4);

      mockExecaFn.mockReset();
      mockExecaFn.mockResolvedValue({
        exitCode: 0,
        stdout: 'container-id',
      } as never);
      await expect(
        guardResultTestHelpers.verifyAwfContainersRemoved('/usr/bin/docker'),
      ).resolves.toBe(false);
    });

    it('removes validated stale agent container IDs', async () => {
      mockExecaFn
        .mockResolvedValueOnce({
          exitCode: 0,
          stdout: '0123456789ab\n',
        } as never)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '' } as never)
        .mockResolvedValueOnce({ exitCode: 0, stdout: '' } as never);

      await expect(guardResultTestHelpers.removeStaleAgentContainers(
        '/usr/bin/docker',
        { HOME: '/safe', PATH: '/usr/bin', DOCKER_HOST: 'unix:///run/docker.sock' },
      )).resolves.toBeUndefined();
      expect(mockExecaFn).toHaveBeenNthCalledWith(
        2,
        '/usr/bin/docker',
        ['rm', '-f', '0123456789ab'],
        expect.objectContaining({ extendEnv: false }),
      );
    });

    it('fails closed for stale-container query, ID, and removal errors', async () => {
      mockExecaFn.mockResolvedValueOnce({ exitCode: 1, stdout: '' } as never);
      await expect(guardResultTestHelpers.removeStaleAgentContainers(
        '/usr/bin/docker',
        {},
      )).rejects.toThrow('verify stale');

      mockExecaFn.mockReset();
      mockExecaFn.mockResolvedValueOnce({
        exitCode: 0,
        stdout: 'not-an-id',
      } as never);
      await expect(guardResultTestHelpers.removeStaleAgentContainers(
        '/usr/bin/docker',
        {},
      )).rejects.toThrow('malformed stale');

      mockExecaFn.mockReset();
      mockExecaFn
        .mockResolvedValueOnce({
          exitCode: 0,
          stdout: '0123456789ab',
        } as never)
        .mockResolvedValueOnce({ exitCode: 1, stdout: '' } as never);
      await expect(guardResultTestHelpers.removeStaleAgentContainers(
        '/usr/bin/docker',
        {},
      )).rejects.toThrow('Unable to remove stale');
    });
  });

  it('does not start a writer or emit a record for an invalid supplied FD', () => {
    const spawn = jest.fn();
    const environment: NodeJS.ProcessEnv = {
      [GUARD_RESULT_FD_ENV]: '9',
    };

    expect(() => createGuardResultSinkFromEnvironment(environment, {
      fstatSync: () => ({ isFIFO: () => false }),
      readlinkSync: jest.fn(),
      readFileSync: jest.fn(),
      closeSync: jest.fn(),
      randomUUID: () => INVOCATION_ID,
      spawn,
    })).toThrow('only an anonymous pipe is accepted');
    expect(spawn).not.toHaveBeenCalled();
    expect(environment[GUARD_RESULT_FD_ENV]).toBeUndefined();
  });

  it.each([0, 1, 2])('rejects reserved standard descriptor %d', (fd) => {
    expect(() => validateAnonymousPipeFd(fd)).toThrow(
      'descriptor number of 3 or greater',
    );
  });

  it('rejects a closed descriptor and unavailable procfs', () => {
    expect(() => validateAnonymousPipeFd(9, {
      fstatSync: () => {
        throw new Error('EBADF');
      },
      readlinkSync: jest.fn(),
      readFileSync: jest.fn(),
    })).toThrow('descriptor is not open');

    expect(() => validateAnonymousPipeFd(9, {
      fstatSync: () => ({ isFIFO: () => true }),
      readlinkSync: () => {
        throw new Error('ENOENT');
      },
      readFileSync: jest.fn(),
    })).toThrow('requires Linux /proc');
  });

  describe('guard-result trust boundary', () => {
    it('rejects Docker daemon access by flag, network endpoint, or custom socket mount', () => {
      expect(() => assertGuardResultTrustBoundary(config({ enableDind: true }), {}))
        .toThrow('--enable-dind');
      expect(() => assertGuardResultTrustBoundary(config(), {
        DOCKER_HOST: 'tcp://host.docker.internal:2375',
      })).toThrow('DOCKER_HOST passthrough');
      expect(() => assertGuardResultTrustBoundary(config({
        volumeMounts: ['/var/run:/host-run:ro'],
      }), {})).toThrow(/protected host control path|symlink-backed custom mount/);
      expect(() => assertGuardResultTrustBoundary(config({
        containerRuntime: 'sbx',
      }), {})).toThrow('external agent runtimes');
    });

    it('rejects host procfs mounts that could address another process descriptor', () => {
      expect(() => assertGuardResultTrustBoundary(config({
        volumeMounts: ['/proc:/host-proc:ro'],
      }), {})).toThrow('protected host control path');
      expect(() => assertGuardResultTrustBoundary(config({
        volumeMounts: ['/:/host-root:ro'],
      }), {})).toThrow('aliases the protected AWF work directory');
      expect(() => assertGuardResultTrustBoundary(config({
        volumeMounts: ['/proc/1/fd:/host-fds:ro'],
      }), {})).toThrow('protected host control path');
      expect(() => assertGuardResultTrustBoundary(config({
        sessionStateDir: '/proc',
      }), {})).toThrow('session state source');
    });

    it('canonicalizes custom mount symlinks before trust-boundary checks', () => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-guard-mount-'));
      const rootLink = path.join(directory, 'host-root');
      fs.symlinkSync('/', rootLink);
      try {
        expect(() => assertGuardResultTrustBoundary(config({
          volumeMounts: [`${rootLink}:/host-root:ro`],
        }), {})).toThrow('symlink-backed custom mount');
      } finally {
        fs.rmSync(directory, { recursive: true, force: true });
      }
    });

    it('rejects alternate mounts that alias the protected AWF work directory', () => {
      expect(() => assertGuardResultTrustBoundary(config({
        workDir: '/tmp/awf-test',
        volumeMounts: ['/tmp:/leak:ro'],
      }), {})).toThrow('aliases the protected AWF work directory');
      expect(() => assertGuardResultTrustBoundary(config({
        workDir: '/tmp/awf-test',
        sessionStateDir: '/tmp',
      }), {})).toThrow('aliases the protected AWF work directory');

      const workDir = fs.mkdtempSync('/tmp/awf-protected-');
      const composeFile = path.join(workDir, 'docker-compose.yml');
      fs.writeFileSync(composeFile, 'secret');
      try {
        expect(() => assertGuardResultTrustBoundary(config({
          workDir,
          volumeMounts: [`${composeFile}:/leak:ro`],
        }), {})).toThrow('aliases the protected AWF work directory');
      } finally {
        fs.rmSync(workDir, { recursive: true, force: true });
      }
    });

    it('allows ordinary mounted output paths because they cannot address the pipe', () => {
      const safeTmp = fs.mkdtempSync('/tmp/gh-aw-guard-mount-');
      try {
        expect(() => assertGuardResultTrustBoundary(config({
          volumeMounts: [
            `${safeTmp}:/tmp/gh-aw:rw`,
            `${process.cwd()}:/workspace:rw`,
          ],
        }), {})).not.toThrow();
      } finally {
        fs.rmSync(safeTmp, { recursive: true, force: true });
      }
    });

    it.each([
      ['unix:///var/run/docker.sock', { kind: 'unix', socketPath: '/var/run/docker.sock' }],
      ['unix:///run/user/1000/docker.sock', { kind: 'unix', socketPath: '/run/user/1000/docker.sock' }],
      ['tcp://localhost:2375', { kind: 'tcp', hostname: 'localhost', port: 2375 }],
      ['tcp://127.0.0.1:2376', { kind: 'tcp', hostname: '127.0.0.1', port: 2376 }],
    ])('accepts exact supported Docker endpoint grammar: %s', (value, expected) => {
      expect(parseGuardResultDockerHost(value)).toEqual(expect.objectContaining(expected));
    });

    it.each([
      '',
      '--host=unix:///var/run/docker.sock',
      ' unix:///var/run/docker.sock',
      'unix:///var/run/docker.sock\n',
      'unix:///tmp/%64ocker.sock',
      'unix:///tmp\\docker.sock',
      'unix:///var/run/../run/docker.sock',
      'unix://relative/docker.sock',
      'unix:///var/run/docker.sock?x=1',
      'tcp://localhost:0',
      'tcp://localhost:65536',
      'tcp://localhost:2375/',
      'tcp://user@localhost:2375',
      'tcp://[::1]:2375',
      'ssh://localhost',
    ])('rejects ambiguous or unsupported Docker endpoint %j', (value) => {
      expect(() => parseGuardResultDockerHost(value)).toThrow();
    });

    it('rejects an AWF Docker socket under agent-visible tmp and all TCP endpoints', () => {
      expect(() => assertGuardResultTrustBoundary(config({
        awfDockerHost: 'unix:///tmp/awf-daemon.sock',
      }), {})).toThrow('agent-writable path');
      expect(() => assertGuardResultTrustBoundary(config({
        awfDockerHost: 'tcp://localhost:2375',
      }), {})).toThrow('cannot be proven unreachable');
    });

    it('rejects Docker routing overrides and host-exposed daemon ports', () => {
      for (const name of [
        'DOCKER_CONTEXT',
        'DOCKER_CONFIG',
        'DOCKER_TLS_VERIFY',
        'DOCKER_CERT_PATH',
        'DOCKER_CLI_PLUGIN_EXTRA_DIRS',
      ]) {
        expect(() => assertGuardResultTrustBoundary(config({
          additionalEnv: { [name]: 'attacker-controlled' },
        }), {})).toThrow(name);
      }
      expect(() => assertGuardResultTrustBoundary(config({
        additionalEnv: { COMPOSE_FILE: '/workspace/attacker.yml' },
      }), {})).toThrow('COMPOSE_FILE');
      expect(() => assertGuardResultTrustBoundary(config({
        enableHostAccess: true,
        allowHostServicePorts: '443,2375',
      }), {})).toThrow('host access cannot be proven');
      expect(() => assertGuardResultTrustBoundary(config({
        enableHostAccess: true,
        allowHostPorts: '2000-3000',
      }), {})).toThrow('host access cannot be proven');
    });
  });

  describe('trusted Docker executable resolution', () => {
    function dockerStats() {
      return {
        isFile: () => true,
        isSocket: () => false,
        uid: 0,
        mode: 0o100755,
      } as fs.Stats;
    }

    it('freezes the canonical absolute executable and skips missing PATH entries', () => {
      const executable = resolveTrustedDockerExecutable(
        config({ workDir: '/secure/work' }),
        { PATH: '/missing:/usr/bin', GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: (candidate) => {
            if (candidate !== '/usr/bin/docker') throw new Error('missing');
          },
          realpathSync: (candidate) => candidate,
          statSync: () => dockerStats(),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      );

      expect(executable).toBe('/usr/bin/docker');
    });

    it('rejects malicious PATH precedence inside an agent-writable workspace', () => {
      expect(() => resolveTrustedDockerExecutable(
        config({ workDir: '/tmp/awf-work' }),
        { PATH: '/workspace/bin:/usr/bin', GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: jest.fn(),
          realpathSync: (candidate) => candidate,
          statSync: () => dockerStats(),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      )).toThrow('agent-writable path');
    });

    it('spawns the canonical target rather than a replaceable PATH symlink', () => {
      const executable = resolveTrustedDockerExecutable(
        config({ workDir: '/tmp/awf-work' }),
        { PATH: '/opt/tools:/usr/bin', GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: jest.fn(),
          realpathSync: (candidate) => (
            candidate === '/opt/tools/docker' ? '/usr/bin/docker' : candidate
          ),
          statSync: () => dockerStats(),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      );

      expect(executable).toBe('/usr/bin/docker');
    });

    it('rejects non-root-owned or writable Docker binaries', () => {
      for (const stats of [
        { ...dockerStats(), uid: 1000 },
        { ...dockerStats(), mode: 0o100775 },
      ]) {
        expect(() => resolveTrustedDockerExecutable(
          config({ workDir: '/tmp/awf-work' }),
          { PATH: '/usr/bin', GITHUB_WORKSPACE: '/workspace' },
          {
            accessSync: jest.fn(),
            realpathSync: (candidate) => candidate,
            statSync: () => stats,
            getRealUserHome: () => '/home/runner',
            cwd: () => '/workspace',
            tmpdir: () => '/tmp',
          },
        )).toThrow('root-owned and not group/world-writable');
      }
    });

    it('resolves and freezes the canonical Unix Docker endpoint', () => {
      const host = resolveTrustedDockerHost(
        config({
          workDir: '/secure/work',
          awfDockerHost: 'unix:///var/run/docker.sock',
        }),
        { GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: jest.fn(),
          realpathSync: (candidate) => (
            candidate === '/var/run/docker.sock' ? '/run/docker.sock' : candidate
          ),
          statSync: () => ({
            isFile: () => false,
            isSocket: () => true,
            uid: 0,
            mode: 0o140660,
          }),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      );

      expect(host).toBe('unix:///run/docker.sock');
    });

    it('rejects a Docker socket symlink that resolves into agent-writable tmp', () => {
      expect(() => resolveTrustedDockerHost(
        config({
          workDir: '/secure/work',
          awfDockerHost: 'unix:///safe/docker.sock',
        }),
        { GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: jest.fn(),
          realpathSync: (candidate) => (
            candidate === '/safe/docker.sock' ? '/tmp/attacker.sock' : candidate
          ),
          statSync: () => ({
            isFile: () => false,
            isSocket: () => true,
            uid: 0,
            mode: 0o140660,
          }),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      )).toThrow('agent-controlled path');
    });

    it('rejects Docker sockets exposed through read-only system mounts', () => {
      expect(() => resolveTrustedDockerHost(
        config({
          workDir: '/secure/work',
          awfDockerHost: 'unix:///opt/docker.sock',
        }),
        { GITHUB_WORKSPACE: '/workspace' },
        {
          accessSync: jest.fn(),
          realpathSync: (candidate) => candidate,
          statSync: () => ({
            isFile: () => false,
            isSocket: () => true,
            uid: 0,
            mode: 0o140660,
          }),
          getRealUserHome: () => '/home/runner',
          cwd: () => '/workspace',
          tmpdir: () => '/tmp',
        },
      )).toThrow('agent-visible path');
    });

    it('builds a minimal Docker child environment with no routing overrides', () => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-docker-home-'));
      const dockerHome = path.join(directory, 'docker-home');
      fs.mkdirSync(dockerHome, { mode: 0o700 });
      try {
        expect(buildTrustedDockerEnvironment(
          '/usr/bin/docker',
          'unix:///run/docker.sock',
          dockerHome,
        )).toEqual({
          HOME: dockerHome,
          PATH: expect.stringMatching(/^\/usr\/bin:/),
          DOCKER_HOST: 'unix:///run/docker.sock',
        });
        expect(
          fs.statSync(dockerHome).mode & 0o077,
        ).toBe(0);
      } finally {
        fs.rmSync(directory, { recursive: true, force: true });
      }
    });

    it('rejects a precreated Docker-home symlink', () => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-docker-home-'));
      const dockerHome = path.join(directory, 'docker-home');
      fs.symlinkSync('/tmp', dockerHome);
      try {
        expect(() => buildTrustedDockerEnvironment(
          '/usr/bin/docker',
          'unix:///run/docker.sock',
          dockerHome,
        )).toThrow('protected Docker home is not a private directory');
      } finally {
        fs.rmSync(directory, { recursive: true, force: true });
      }
    });

    it('creates control state only in a host-only runner directory', () => {
      const runnerTemp = fs.mkdtempSync(
        path.join(path.dirname(process.cwd()), 'awf-control-root-'),
      );
      try {
        const controlDirectory = createGuardResultControlDirectory(
          config(),
          {
            RUNNER_TEMP: runnerTemp,
            GITHUB_WORKSPACE: process.cwd(),
          },
        );
        expect(controlDirectory.startsWith(`${runnerTemp}${path.sep}`)).toBe(true);
        expect(fs.statSync(controlDirectory).mode & 0o077).toBe(0);
        expect(() => createGuardResultControlDirectory(
          config(),
          {
            RUNNER_TEMP: runnerTemp,
            GITHUB_WORKSPACE: process.cwd(),
          },
        )).toThrow('another guarded invocation or stale lock');
        fs.rmSync(controlDirectory, { recursive: true, force: true });
      } finally {
        fs.rmSync(runnerTemp, { recursive: true, force: true });
      }
    });

    it('rejects a control root visible through the agent /tmp mount', () => {
      expect(() => createGuardResultControlDirectory(
        config(),
        {
          RUNNER_TEMP: '/tmp',
          GITHUB_WORKSPACE: process.cwd(),
        },
      )).toThrow('no host-only control directory');
    });
  });

  it('rejects a precreated regular file and a symlink opened to that file', () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-guard-fd-'));
    const target = path.join(directory, 'attacker-target');
    const link = path.join(directory, 'attacker-link');
    fs.writeFileSync(target, 'agent-forged-guard');
    fs.symlinkSync(target, link);
    const targetFd = fs.openSync(target, 'w');
    const linkFd = fs.openSync(link, 'w');

    try {
      expect(() => validateAnonymousPipeFd(targetFd))
        .toThrow('only an anonymous pipe is accepted');
      expect(() => validateAnonymousPipeFd(linkFd))
        .toThrow('only an anonymous pipe is accepted');
    } finally {
      fs.closeSync(targetFd);
      fs.closeSync(linkFd);
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it('accepts only a Linux anonymous pipe target', () => {
    const dependencies = {
      fstatSync: jest.fn(() => ({ isFIFO: () => true } as fs.Stats)),
      readlinkSync: jest.fn(() => 'pipe:[123456]'),
      readFileSync: jest.fn(() => 'flags:\t01\n'),
    };

    expect(() => validateAnonymousPipeFd(3, dependencies)).not.toThrow();
  });

  it('rejects a named FIFO even though fstat reports FIFO', () => {
    const dependencies = {
      fstatSync: jest.fn(() => ({ isFIFO: () => true } as fs.Stats)),
      readlinkSync: jest.fn(() => '/tmp/gh-aw/attacker-fifo'),
      readFileSync: jest.fn(() => 'flags:\t01\n'),
    };

    expect(() => validateAnonymousPipeFd(3, dependencies))
      .toThrow('named FIFOs and filesystem-backed descriptors are rejected');
  });

  it('rejects the read end of an anonymous pipe before agent launch', () => {
    expect(() => validateAnonymousPipeFd(3, {
      fstatSync: () => ({ isFIFO: () => true }),
      readlinkSync: () => 'pipe:[123456]',
      readFileSync: () => 'flags:\t00\n',
    })).toThrow('descriptor is not writable');
  });
});
