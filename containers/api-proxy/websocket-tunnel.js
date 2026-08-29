'use strict';

const http = require('http');
const tls = require('tls');
const { URL } = require('url');
const { computeTokenBudgetUsage } = require('./token-budget-log');
const { applyCopilotHostHeaders, mergeInjectedHeaders } = require('./request-headers');

function extractRequestModelFromUrl(url) {
  if (typeof url !== 'string' || !url.startsWith('/')) return null;
  try {
    const parsed = new URL(url, 'http://awf.local');
    const model = parsed.searchParams.get('model');
    return model && model.length > 0 ? model : null;
  } catch {
    return null;
  }
}

const MAX_WEBSOCKET_HANDSHAKE_BYTES = 16 * 1024;

function observeWebSocketHandshake(socket, onStatus) {
  let buffered = Buffer.alloc(0);
  let observedBytes = 0;
  let done = false;

  function finish(statusCode) {
    if (done) return;
    done = true;
    socket.removeListener('data', onData);
    socket.removeListener('close', onClose);
    socket.removeListener('error', onClose);
    onStatus(statusCode);
  }

  function onData(chunk) {
    const incoming = Buffer.from(chunk);
    observedBytes += incoming.length;
    buffered = Buffer.concat([buffered, incoming]);
    if (observedBytes > MAX_WEBSOCKET_HANDSHAKE_BYTES) {
      finish(null);
      return;
    }
    while (true) {
      const headerEnd = buffered.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      const statusLineEnd = buffered.indexOf('\r\n');
      const statusLine = buffered.subarray(0, statusLineEnd).toString('ascii');
      const match = statusLine.match(/^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/);
      if (!match) {
        finish(null);
        return;
      }
      const statusCode = Number(match[1]);
      if (statusCode >= 100 && statusCode < 200 && statusCode !== 101) {
        buffered = buffered.subarray(headerEnd + 4);
        continue;
      }
      finish(statusCode);
      return;
    }
  }

  function onClose() {
    finish(null);
  }

  socket.on('data', onData);
  socket.once('close', onClose);
  socket.once('error', onClose);
}

function createProxyErrorResponder({
  metrics,
  logRequest,
  sanitizeForLog,
  req,
  socket,
  provider,
  requestId,
  requestToken,
  startTime,
  recordLocalProxyResponse,
  onAbort,
}) {
  let finalized = false;
  function finalize(isError, description) {
    if (finalized) return;
    finalized = true;
    const duration = Date.now() - startTime;
    metrics.gaugeDec('active_requests', { provider });
    if (isError) {
      metrics.increment('requests_errors_total', { provider });
      logRequest('error', 'websocket_upgrade_failed', {
        request_id: requestId, provider, path: sanitizeForLog(req.url),
        duration_ms: duration, error: sanitizeForLog(String(description || 'unknown error')),
      });
    } else {
      metrics.increment('requests_total', { provider, method: 'GET', status_class: '1xx' });
      metrics.observe('request_duration_ms', duration, { provider });
      logRequest('info', 'websocket_upgrade_complete', {
        request_id: requestId, provider, path: sanitizeForLog(req.url), duration_ms: duration,
      });
    }
  }

  function abort(reason, ...extra) {
    const shouldRecord = typeof onAbort !== 'function' || onAbort() !== false;
    finalize(true, reason);
    if (shouldRecord) {
      recordLocalProxyResponse({
        eventType: 'websocket_tunnel_error',
        requestId,
        provider,
        statusCode: 502,
        requestToken,
      });
    }
    if (!socket.destroyed && socket.writable) {
      socket.write('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
    }
    socket.destroy();
    for (const s of extra) {
      if (s && !s.destroyed) s.destroy();
    }
  }

  return { finalize, abort };
}

function createWebSocketTunnel({
  HTTPS_PROXY,
  metrics,
  logRequest,
  sanitizeForLog,
  shouldStripHeader,
  trackWebSocketTokenUsage,
  recordLocalProxyResponse,
  recordUpstreamResponse,
  completeProxyRequest,
}) {
  return function openWebSocketTunnel({
    req,
    socket,
    head,
    targetHost,
    injectHeaders,
    provider,
    requestId,
    requestToken,
    startTime,
    upstreamPath,
    requestModel,
    onSocketsReady,
  }) {
    let preSecureTerminal = false;
    let secure = false;
    const recordPreSecureFailure = (eventType, statusCode) => {
      if (preSecureTerminal || secure) return;
      preSecureTerminal = true;
      recordLocalProxyResponse({
        eventType,
        requestId,
        provider,
        statusCode,
        requestToken,
      });
    };
    const { finalize, abort } = createProxyErrorResponder({
      metrics,
      logRequest,
      sanitizeForLog,
      req,
      socket,
      provider,
      requestId,
      requestToken,
      startTime,
      recordLocalProxyResponse,
      onAbort: () => {
        if (preSecureTerminal) return false;
        preSecureTerminal = true;
        return true;
      },
    });

    if (!HTTPS_PROXY) {
      abort('No Squid proxy configured (HTTPS_PROXY not set)');
      return;
    }

    let proxyUrl;
    try {
      proxyUrl = new URL(HTTPS_PROXY);
    } catch (err) {
      abort(`Invalid proxy URL: ${err.message}`);
      return;
    }

    const proxyHost = proxyUrl.hostname;
    const proxyPort = parseInt(proxyUrl.port, 10) || 3128;

    const connectReq = http.request({
      host: proxyHost,
      port: proxyPort,
      method: 'CONNECT',
      path: `${targetHost}:443`,
      headers: { 'Host': `${targetHost}:443` },
    });
    let connectCompleted = false;
    const onEarlyClientClose = () => {
      recordPreSecureFailure('websocket_client_closed_before_handshake', 499);
      if (typeof connectReq.destroy === 'function') connectReq.destroy();
    };
    const onEarlyClientError = () => {
      recordPreSecureFailure('websocket_client_error_before_handshake', 499);
      if (typeof connectReq.destroy === 'function') connectReq.destroy();
    };
    socket.once('close', onEarlyClientClose);
    socket.once('error', onEarlyClientError);

    connectReq.once('error', (err) => abort(`CONNECT error: ${err.message}`));
    connectReq.once('close', () => {
      if (!connectCompleted) abort('CONNECT closed before response');
    });

    connectReq.once('connect', (connectRes, tunnel) => {
      connectCompleted = true;
      if (connectRes.statusCode !== 200) {
        abort(`CONNECT failed: HTTP ${connectRes.statusCode}`, tunnel);
        return;
      }

      const tlsSocket = tls.connect({ socket: tunnel, servername: targetHost, rejectUnauthorized: true });
      const onTlsError = (err) => abort(`TLS handshake error: ${err.message}`, tunnel);
      const onTlsClose = () => abort('TLS closed before WebSocket handshake', tunnel);
      tlsSocket.once('error', onTlsError);
      tlsSocket.once('close', onTlsClose);

      tlsSocket.once('secureConnect', () => {
        secure = true;
        socket.removeListener('close', onEarlyClientClose);
        socket.removeListener('error', onEarlyClientError);
        tlsSocket.removeListener('error', onTlsError);
        tlsSocket.removeListener('close', onTlsClose);

        const forwardHeaders = {};
        for (const [name, value] of Object.entries(req.headers)) {
          if (!shouldStripHeader(name)) forwardHeaders[name] = value;
        }
        mergeInjectedHeaders(forwardHeaders, injectHeaders, targetHost);
        applyCopilotHostHeaders(forwardHeaders, targetHost);
        forwardHeaders.host = targetHost;

        let upgradeReqStr = `GET ${upstreamPath} HTTP/1.1\r\n`;
        for (const [name, value] of Object.entries(forwardHeaders)) {
          upgradeReqStr += `${name}: ${value}\r\n`;
        }
        upgradeReqStr += '\r\n';
        tlsSocket.write(upgradeReqStr);

        if (head && head.length > 0) tlsSocket.write(head);

        if (typeof onSocketsReady === 'function') {
          onSocketsReady(socket, tlsSocket);
        }

        let handshakeTerminal = false;
        let transportFailureRecorded = false;
        const recordTransportFailure = (eventType, statusCode) => {
          if (transportFailureRecorded) return;
          transportFailureRecorded = true;
          recordLocalProxyResponse({
            eventType,
            requestId,
            provider,
            statusCode,
            requestToken,
          });
        };
        observeWebSocketHandshake(tlsSocket, (statusCode) => {
          handshakeTerminal = true;
          if (statusCode === null) {
            recordTransportFailure('websocket_handshake_invalid', 502);
            return;
          }
          recordUpstreamResponse({
            requestId,
            provider,
            statusCode,
            requestToken,
            completeRequest: statusCode !== 101,
          });
        });
        tlsSocket.pipe(socket);
        socket.pipe(tlsSocket);

        trackWebSocketTokenUsage(tlsSocket, {
          requestId,
          provider,
          path: sanitizeForLog(req.url),
          startTime,
          metrics,
          requestModel: requestModel || extractRequestModelFromUrl(req.url),
          onUsage: (normalizedUsage, model) =>
            computeTokenBudgetUsage({ logRequest, requestId, provider }, normalizedUsage, model),
        });

        socket.once('close', () => {
          if (!handshakeTerminal) {
            recordTransportFailure('websocket_client_closed', 499);
          }
          finalize(false);
          if (handshakeTerminal) completeProxyRequest(requestToken);
          tlsSocket.destroy();
        });
        tlsSocket.once('close', () => {
          if (!handshakeTerminal) {
            recordTransportFailure('websocket_upstream_closed', 502);
          }
          finalize(false);
          if (handshakeTerminal) completeProxyRequest(requestToken);
          socket.destroy();
        });
        socket.on('error', () => {
          recordTransportFailure('websocket_client_error', 499);
          socket.destroy();
        });
        tlsSocket.on('error', () => {
          recordTransportFailure('websocket_upstream_error', 502);
          tlsSocket.destroy();
        });
      });
    });

    connectReq.end();
  };
}

module.exports = {
  createWebSocketTunnel,
  extractRequestModelFromUrl,
  observeWebSocketHandshake,
};
