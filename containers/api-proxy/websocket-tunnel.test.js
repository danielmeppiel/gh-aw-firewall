const { EventEmitter } = require('events');
const {
  createWebSocketTunnel,
  extractRequestModelFromUrl,
  observeWebSocketHandshake,
} = require('./websocket-tunnel');

function makeSocket() {
  const socket = new EventEmitter();
  socket.write = jest.fn();
  socket.destroy = jest.fn();
  socket.writable = true;
  socket.destroyed = false;
  return socket;
}

describe('websocket-tunnel', () => {
  it('extracts request model from websocket URL query', () => {
    expect(extractRequestModelFromUrl('/v1/chat/completions?model=auto')).toBe('auto');
    expect(extractRequestModelFromUrl('/v1/chat/completions?foo=bar')).toBeNull();
  });

  it('returns 502 when HTTPS_PROXY is not configured', () => {
    const metrics = {
      gaugeDec: jest.fn(),
      increment: jest.fn(),
      observe: jest.fn(),
    };
    const logRequest = jest.fn();
    const socket = makeSocket();
    const openWebSocketTunnel = createWebSocketTunnel({
      HTTPS_PROXY: '',
      metrics,
      logRequest,
      sanitizeForLog: (v) => String(v || ''),
      shouldStripHeader: () => false,
      trackWebSocketTokenUsage: jest.fn(),
      recordLocalProxyResponse: jest.fn(),
      recordUpstreamResponse: jest.fn(),
    });

    openWebSocketTunnel({
      req: { url: '/v1/responses', headers: {} },
      socket,
      head: Buffer.alloc(0),
      targetHost: 'api.openai.com',
      injectHeaders: {},
      provider: 'openai',
      requestId: 'req-1',
      startTime: Date.now(),
      upstreamPath: '/v1/responses',
    });

    expect(socket.write).toHaveBeenCalledWith(expect.stringContaining('HTTP/1.1 502 Bad Gateway'));
    expect(socket.destroy).toHaveBeenCalled();
  });

  it('observes one split upstream WebSocket handshake status', () => {
    const socket = makeSocket();
    const onStatus = jest.fn();
    observeWebSocketHandshake(socket, onStatus);

    socket.emit('data', Buffer.from('HTTP/1.1 403 For'));
    socket.emit('data', Buffer.from('bidden\r\nContent-Length: 0\r\n\r\n'));
    socket.emit('data', Buffer.from('ignored'));

    expect(onStatus).toHaveBeenCalledTimes(1);
    expect(onStatus).toHaveBeenCalledWith(403);
  });

  it('invalidates malformed and oversized handshake headers', () => {
    const malformed = makeSocket();
    const malformedStatus = jest.fn();
    observeWebSocketHandshake(malformed, malformedStatus);
    malformed.emit('data', Buffer.from('NOT HTTP\r\n\r\n'));
    expect(malformedStatus).toHaveBeenCalledWith(null);

    const oversized = makeSocket();
    const oversizedStatus = jest.fn();
    observeWebSocketHandshake(oversized, oversizedStatus);
    oversized.emit('data', Buffer.alloc(17 * 1024, 0x61));
    expect(oversizedStatus).toHaveBeenCalledWith(null);
  });

  it('ignores informational responses until the final WebSocket status', () => {
    const socket = makeSocket();
    const onStatus = jest.fn();
    observeWebSocketHandshake(socket, onStatus);

    socket.emit('data', Buffer.from(
      'HTTP/1.1 103 Early Hints\r\nLink: </model>\r\n\r\n',
    ));
    expect(onStatus).not.toHaveBeenCalled();
    socket.emit('data', Buffer.from(
      'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n',
    ));

    expect(onStatus).toHaveBeenCalledTimes(1);
    expect(onStatus).toHaveBeenCalledWith(403);
  });

  it('invalidates a handshake that closes before a final status', () => {
    const socket = makeSocket();
    const onStatus = jest.fn();
    observeWebSocketHandshake(socket, onStatus);
    socket.emit('close');
    expect(onStatus).toHaveBeenCalledWith(null);
  });
});
