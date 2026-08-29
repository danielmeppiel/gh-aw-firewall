import { startContainers } from './container-lifecycle';
import {
  getAwfDockerExecutable,
  getLocalDockerEnv,
  setAwfDockerEnvironment,
  setAwfDockerExecutable,
  setAwfDockerHost,
} from './docker-host';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';

// Mock execa module
import { mockExecaFn } from './test-helpers/mock-execa.test-utils';
// eslint-disable-next-line @typescript-eslint/no-require-imports
jest.mock('execa', () => require('./test-helpers/mock-execa.test-utils').execaMockFactory());

describe('setAwfDockerHost / getLocalDockerEnv (DOCKER_HOST isolation)', () => {
  const originalDockerHost = process.env.DOCKER_HOST;
  const originalDockerContext = process.env.DOCKER_CONTEXT;
  const originalDockerConfig = process.env.DOCKER_CONFIG;

  afterEach(() => {
    // Restore env and reset override after each test
    if (originalDockerHost === undefined) {
      delete process.env.DOCKER_HOST;
    } else {
      process.env.DOCKER_HOST = originalDockerHost;
    }
    for (const [name, value] of [
      ['DOCKER_CONTEXT', originalDockerContext],
      ['DOCKER_CONFIG', originalDockerConfig],
    ] as const) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    setAwfDockerHost(undefined);
    setAwfDockerExecutable('docker');
    setAwfDockerEnvironment(undefined);
    jest.clearAllMocks();
  });

  /** Run startContainers and return the env passed to the first docker compose call. */
  async function runStartContainersAndGetComposeEnv(): Promise<
    Record<string, string | undefined> | undefined
  > {
    const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-test-'));
    try {
      mockExecaFn.mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 } as any); // docker rm
      mockExecaFn.mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 } as any); // docker compose up

      await startContainers(testDir, ['github.com']);

      const composeCalls = mockExecaFn.mock.calls.filter(
        (call: any[]) => call[1]?.[0] === 'compose'
      );
      expect(composeCalls.length).toBeGreaterThan(0);
      return composeCalls[0][2]?.env as Record<string, string | undefined> | undefined;
    } finally {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  }

  it('docker compose up should forward a loopback TCP DOCKER_HOST to the docker CLI', async () => {
    process.env.DOCKER_HOST = 'tcp://localhost:2375';
    const composeEnv = await runStartContainersAndGetComposeEnv();
    // tcp://localhost DOCKER_HOST must be passed through to docker compose (ARC/DinD support)
    expect(composeEnv).toBeDefined();
    expect(composeEnv!.DOCKER_HOST).toBe('tcp://localhost:2375');
  });

  it('docker compose up should keep a unix:// DOCKER_HOST in the env', async () => {
    process.env.DOCKER_HOST = 'unix:///var/run/docker.sock';
    const composeEnv = await runStartContainersAndGetComposeEnv();
    expect(composeEnv).toBeDefined();
    expect(composeEnv!.DOCKER_HOST).toBe('unix:///var/run/docker.sock');
  });

  it('setAwfDockerHost should override DOCKER_HOST for AWF operations', async () => {
    process.env.DOCKER_HOST = 'tcp://localhost:2375'; // CLI override wins over env var
    setAwfDockerHost('unix:///run/user/1000/docker.sock');
    const composeEnv = await runStartContainersAndGetComposeEnv();
    expect(composeEnv).toBeDefined();
    expect(composeEnv!.DOCKER_HOST).toBe('unix:///run/user/1000/docker.sock');
  });

  it('getLocalDockerEnv returns a ProcessEnv-shaped object', () => {
    const env = getLocalDockerEnv();
    expect(env).toBeDefined();
    expect(typeof env).toBe('object');
  });

  it('getLocalDockerEnv clears a non-loopback TCP DOCKER_HOST', () => {
    process.env.DOCKER_HOST = 'tcp://192.168.1.100:2375';
    const env = getLocalDockerEnv();
    // Non-loopback TCP must be removed so docker CLI falls back to the local socket
    expect(env.DOCKER_HOST).toBeUndefined();
  });

  it('freezes an absolute Docker executable for post-agent teardown', () => {
    setAwfDockerExecutable('/usr/bin/docker');
    expect(getAwfDockerExecutable()).toBe('/usr/bin/docker');
  });

  it('uses only the frozen minimal Docker child environment', () => {
    process.env.DOCKER_CONTEXT = 'attacker-context';
    process.env.DOCKER_CONFIG = '/tmp/attacker-config';
    setAwfDockerEnvironment({
      HOME: '/home/runner',
      PATH: '/usr/bin:/bin',
      DOCKER_HOST: 'unix:///run/docker.sock',
    });

    expect(getLocalDockerEnv()).toEqual({
      HOME: '/home/runner',
      PATH: '/usr/bin:/bin',
      DOCKER_HOST: 'unix:///run/docker.sock',
    });
  });
});
