'use strict';

const { createRateLimitChecker } = require('./rate-limit');
const {
  getGuardResultReflectState,
  resetGuardResultStateForTests,
} = require('./guard-result-state');

describe('HTTP rate limit terminal state', () => {
  beforeEach(() => resetGuardResultStateForTests());

  it('records the 429 so an earlier guard cannot remain terminal', () => {
    const limiter = {
      check: jest.fn(() => ({
        allowed: false,
        limitType: 'rpm',
        limit: 1,
        remaining: 0,
        resetAt: 123,
        retryAfter: 60,
      })),
    };
    const res = {
      writeHead: jest.fn(),
      end: jest.fn(),
    };
    const checkRateLimit = createRateLimitChecker({
      limiter,
      metrics: { increment: jest.fn() },
      logRequest: jest.fn(),
      generateRequestId: () => 'proxy-request-id',
      isValidRequestId: () => false,
    });

    expect(checkRateLimit({ headers: {} }, res, 'openai', 10)).toBe(true);
    expect(getGuardResultReflectState().last_terminal_event)
      .toEqual(expect.objectContaining({
        kind: 'local_response',
        type: 'rate_limited',
        status_code: 429,
        request_id: 'proxy-request-id',
      }));
  });
});
