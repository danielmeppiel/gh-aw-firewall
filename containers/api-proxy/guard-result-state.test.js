'use strict';

const {
  GUARD_RESULT_SCHEMA_VERSION,
  beginProxyRequest,
  recordLocalGuardRejection,
  recordLocalProxyResponse,
  recordUpstreamResponse,
  getGuardResultReflectState,
  resetGuardResultStateForTests,
} = require('./guard-result-state');

describe('guard result state', () => {
  const savedEnv = {};

  beforeEach(() => {
    for (const name of [
      'AWF_GUARD_RESULT_INVOCATION_ID',
      'GITHUB_RUN_ID',
      'GITHUB_RUN_ATTEMPT',
      'AWF_VERSION',
    ]) {
      savedEnv[name] = process.env[name];
    }
    process.env.AWF_GUARD_RESULT_INVOCATION_ID = '123e4567-e89b-42d3-a456-426614174000';
    process.env.GITHUB_RUN_ID = '12345';
    process.env.GITHUB_RUN_ATTEMPT = '2';
    process.env.AWF_VERSION = '0.23.1-test';
    resetGuardResultStateForTests();
  });

  afterEach(() => {
    for (const [name, value] of Object.entries(savedEnv)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    resetGuardResultStateForTests();
  });

  it('emits a versioned, secret-free local AI-credit guard event', () => {
    recordLocalGuardRejection({
      guardType: 'ai_credits_limit_exceeded',
      requestId: 'client-visible-request',
      provider: 'copilot',
      statusCode: 403,
      guardLogFields: {
        total_ai_credits: 1.25,
        max_ai_credits: 1,
        hard_cap: false,
        authorization: 'Bearer never-retain-this',
        prompt: 'never-retain-this-prompt',
        response_body: 'never-retain-this-response',
      },
    });

    const snapshot = getGuardResultReflectState();
    expect(snapshot.schema_version).toBe(GUARD_RESULT_SCHEMA_VERSION);
    expect(snapshot.invocation).toEqual({
      id: '123e4567-e89b-42d3-a456-426614174000',
      github_run_id: '12345',
      github_run_attempt: '2',
    });
    expect(snapshot.proxy).toEqual(expect.objectContaining({
      instance_id: expect.stringMatching(/^[0-9a-f-]{36}$/),
      started_at: expect.any(String),
      version: '0.23.1-test',
    }));
    expect(Object.keys(snapshot).sort()).toEqual([
      'invocation',
      'last_terminal_event',
      'local_guard_rejections',
      'proxy',
      'requests',
      'schema_version',
      'snapshot_at',
      'upstream_http_403',
    ]);
    expect(snapshot.requests).toEqual({ generation: 0, active: 0 });
    expect(Object.keys(snapshot.last_terminal_event).sort()).toEqual([
      'event_id',
      'hard_cap',
      'kind',
      'max_ai_credits',
      'occurred_at',
      'provider',
      'request_id',
      'sequence',
      'status_code',
      'total_ai_credits',
      'type',
    ]);
    expect(snapshot.last_terminal_event).toEqual(expect.objectContaining({
      kind: 'local_guard',
      type: 'ai_credits_limit_exceeded',
      status_code: 403,
      provider: 'copilot',
      request_id: 'client-visible-request',
      sequence: 1,
      total_ai_credits: 1.25,
      max_ai_credits: 1,
    }));
    expect(JSON.stringify(snapshot)).not.toMatch(
      /never-retain|authorization|prompt|response_body/i,
    );
  });

  it('binds classification to terminal sequence instead of prior 403 counts', () => {
    recordUpstreamResponse({
      requestId: 'upstream-403',
      provider: 'openai',
      statusCode: 403,
    });
    recordLocalGuardRejection({
      guardType: 'ai_credits_limit_exceeded',
      requestId: 'local-guard',
      provider: 'openai',
      statusCode: 403,
      guardLogFields: {
        total_ai_credits: 2,
        max_ai_credits: 1,
      },
    });
    recordUpstreamResponse({
      requestId: 'later-success',
      provider: 'openai',
      statusCode: 200,
    });

    const snapshot = getGuardResultReflectState();
    expect(snapshot.upstream_http_403.count).toBe(1);
    expect(snapshot.local_guard_rejections.count).toBe(1);
    expect(snapshot.last_terminal_event).toEqual(expect.objectContaining({
      kind: 'upstream_response',
      status_code: 200,
      sequence: 3,
      request_id: 'later-success',
    }));
  });

  it('does not record malformed AI-credit evidence', () => {
    recordLocalGuardRejection({
      guardType: 'ai_credits_limit_exceeded',
      requestId: 'request',
      provider: 'openai',
      statusCode: 403,
      guardLogFields: {
        total_ai_credits: 1,
        max_ai_credits: 'not-a-number',
      },
    });

    const snapshot = getGuardResultReflectState();
    expect(snapshot.local_guard_rejections.count).toBe(0);
    expect(snapshot.last_terminal_event).toBeNull();
  });

  it('invalidates a prior credit guard with a later proxy-owned terminal response', () => {
    recordLocalGuardRejection({
      guardType: 'ai_credits_limit_exceeded',
      requestId: 'credit-guard',
      provider: 'openai',
      statusCode: 403,
      guardLogFields: {
        total_ai_credits: 2,
        max_ai_credits: 1,
      },
    });
    recordLocalProxyResponse({
      eventType: 'rate_limited',
      requestId: 'later-rate-limit',
      provider: 'openai',
      statusCode: 429,
    });

    const snapshot = getGuardResultReflectState();
    expect(snapshot.last_terminal_event).toEqual(expect.objectContaining({
      kind: 'local_response',
      type: 'rate_limited',
      status_code: 429,
      sequence: 2,
    }));
    expect(snapshot.local_guard_rejections.last_ai_credits_limit_exceeded)
      .toEqual(expect.objectContaining({ request_id: 'credit-guard' }));
  });

  it('tracks request generations until their terminal event', () => {
    const requestToken = beginProxyRequest();
    expect(getGuardResultReflectState().requests)
      .toEqual({ generation: 1, active: 1 });

    recordLocalProxyResponse({
      eventType: 'request_error',
      requestId: 'failed-request',
      requestToken,
      provider: 'openai',
      statusCode: 502,
    });
    expect(getGuardResultReflectState().requests)
      .toEqual({ generation: 1, active: 0 });
  });
});
