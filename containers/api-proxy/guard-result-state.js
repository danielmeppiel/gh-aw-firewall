'use strict';

const crypto = require('crypto');

const GUARD_RESULT_SCHEMA_VERSION = 1;
const PROXY_INSTANCE_ID = crypto.randomUUID();
const PROXY_STARTED_AT = new Date().toISOString();
const SAFE_TOKEN_PATTERN = /^[A-Za-z0-9_.:/-]+$/;

function createState() {
  return {
    requestGeneration: 0,
    activeRequestTokens: new Set(),
    terminalSequence: 0,
    lastTerminalEvent: null,
    localGuardCount: 0,
    localGuardByType: Object.create(null),
    lastLocalGuard: null,
    lastAiCreditsLimit: null,
    upstreamHttp403Count: 0,
    lastUpstreamHttp403: null,
  };
}

let state = createState();

function beginProxyRequest() {
  const token = crypto.randomUUID();
  state.requestGeneration += 1;
  state.activeRequestTokens.add(token);
  return token;
}

function completeProxyRequest(requestToken) {
  if (typeof requestToken === 'string') {
    state.activeRequestTokens.delete(requestToken);
  }
}

function safeToken(value, maxLength) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    return null;
  }
  return SAFE_TOKEN_PATTERN.test(value) ? value : null;
}

function finiteNonNegative(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? value
    : null;
}

function finitePositive(value) {
  return typeof value === 'number' && Number.isFinite(value) && value > 0
    ? value
    : null;
}

/**
 * Record a local proxy guard decision. Only allowlisted scalar telemetry is
 * retained; request bodies, prompts, headers, and credentials are never accepted.
 */
function recordLocalGuardRejection({
  guardType,
  requestId,
  provider,
  statusCode,
  guardLogFields = {},
  requestToken,
}) {
  const type = safeToken(guardType, 80);
  const safeProvider = safeToken(provider, 40);
  if (!type || !safeProvider || !Number.isInteger(statusCode)) {
    return;
  }

  const aiCreditsFields = {};
  if (type === 'ai_credits_limit_exceeded') {
    const total = finiteNonNegative(guardLogFields.total_ai_credits);
    const max = finitePositive(guardLogFields.max_ai_credits);
    if (total === null || max === null) {
      return;
    }
    aiCreditsFields.total_ai_credits = total;
    aiCreditsFields.max_ai_credits = max;
    aiCreditsFields.hard_cap = guardLogFields.hard_cap === true;
  }

  const event = {
    event_id: crypto.randomUUID(),
    sequence: ++state.terminalSequence,
    occurred_at: new Date().toISOString(),
    kind: 'local_guard',
    type,
    status_code: statusCode,
    provider: safeProvider,
    request_id: safeToken(requestId, 128),
    ...aiCreditsFields,
  };

  if (type === 'ai_credits_limit_exceeded') {
    state.lastAiCreditsLimit = event;
  }
  state.localGuardCount += 1;
  state.localGuardByType[type] = (state.localGuardByType[type] || 0) + 1;
  state.lastLocalGuard = event;
  state.lastTerminalEvent = event;
  completeProxyRequest(requestToken);
}

/**
 * Record an upstream response observed by the proxy. The terminal sequence binds
 * classification to the last completed decision rather than unrelated prior errors.
 */
function recordUpstreamResponse({
  requestId,
  provider,
  statusCode,
  requestToken,
  completeRequest = true,
}) {
  const safeProvider = safeToken(provider, 40);
  if (!safeProvider || !Number.isInteger(statusCode) || statusCode < 100 || statusCode > 599) {
    return;
  }
  const event = {
    event_id: crypto.randomUUID(),
    sequence: ++state.terminalSequence,
    occurred_at: new Date().toISOString(),
    kind: 'upstream_response',
    status_code: statusCode,
    provider: safeProvider,
    request_id: safeToken(requestId, 128),
  };
  state.lastTerminalEvent = event;
  if (statusCode === 403) {
    state.upstreamHttp403Count += 1;
    state.lastUpstreamHttp403 = event;
  }
  if (completeRequest) completeProxyRequest(requestToken);
}

/**
 * Advance the terminal sequence for a proxy-owned response that is neither an
 * upstream response nor a security-guard decision. This prevents a prior guard
 * event from remaining terminal after a later rate limit, validation failure,
 * or transport abort.
 */
function recordLocalProxyResponse({
  eventType,
  requestId,
  provider,
  statusCode,
  requestToken,
  completeRequest = true,
}) {
  const type = safeToken(eventType, 80);
  const safeProvider = safeToken(provider, 40);
  if (!type
    || !safeProvider
    || !Number.isInteger(statusCode)
    || statusCode < 100
    || statusCode > 599) {
    return;
  }
  state.lastTerminalEvent = {
    event_id: crypto.randomUUID(),
    sequence: ++state.terminalSequence,
    occurred_at: new Date().toISOString(),
    kind: 'local_response',
    type,
    status_code: statusCode,
    provider: safeProvider,
    request_id: safeToken(requestId, 128),
  };
  if (completeRequest) completeProxyRequest(requestToken);
}

function optionalIdentity(name) {
  const value = process.env[name]?.trim();
  return value && value.length <= 128 && SAFE_TOKEN_PATTERN.test(value) ? value : null;
}

function getGuardResultReflectState() {
  return {
    schema_version: GUARD_RESULT_SCHEMA_VERSION,
    invocation: {
      id: optionalIdentity('AWF_GUARD_RESULT_INVOCATION_ID'),
      github_run_id: optionalIdentity('GITHUB_RUN_ID'),
      github_run_attempt: optionalIdentity('GITHUB_RUN_ATTEMPT'),
    },
    proxy: {
      instance_id: PROXY_INSTANCE_ID,
      started_at: PROXY_STARTED_AT,
      version: optionalIdentity('AWF_VERSION') || '0.0.0-dev',
    },
    requests: {
      generation: state.requestGeneration,
      active: state.activeRequestTokens.size,
    },
    snapshot_at: new Date().toISOString(),
    last_terminal_event: state.lastTerminalEvent,
    local_guard_rejections: {
      count: state.localGuardCount,
      by_type: { ...state.localGuardByType },
      last: state.lastLocalGuard,
      last_ai_credits_limit_exceeded: state.lastAiCreditsLimit,
    },
    upstream_http_403: {
      count: state.upstreamHttp403Count,
      last: state.lastUpstreamHttp403,
    },
  };
}

function resetGuardResultStateForTests() {
  state = createState();
}

module.exports = {
  GUARD_RESULT_SCHEMA_VERSION,
  beginProxyRequest,
  completeProxyRequest,
  recordLocalGuardRejection,
  recordLocalProxyResponse,
  recordUpstreamResponse,
  getGuardResultReflectState,
  resetGuardResultStateForTests,
};
