import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawn, type ChildProcess } from 'child_process';
import execa from 'execa';
import {
  AGENT_CONTAINER_NAME,
  API_PROXY_CONTAINER_NAME,
  IPTABLES_INIT_CONTAINER_NAME,
  SQUID_CONTAINER_NAME,
} from './constants';
import { getLocalDockerEnv } from './docker-host';
import { readEnvFile } from './github-env';
import { getRealUserHome } from './host-identity';
import {
  HOME_TOOL_PATHS,
  etcAllowlist,
  systemDirectories,
} from './config/mount-policy';
import type { WrapperConfig } from './types';
import { GUARDED_PIPE_BUF_BYTES } from './guard-result-pipe-write';
import { INTERNAL_GUARD_RESULT_WRITER_ARG } from './guard-result-writer';

export const GUARD_RESULT_FD_ENV = 'AWF_GUARD_RESULT_FD';
export const GUARD_RESULT_SCHEMA_VERSION = 1;
export const GUARD_RESULT_MAX_BYTES = GUARDED_PIPE_BUF_BYTES;

const REFLECT_MAX_BYTES = 1024 * 1024;
const REFLECT_TIMEOUT_MS = 5000;
const MAX_SNAPSHOT_AGE_MS = 30_000;
const MAX_CLOCK_SKEW_MS = 5000;
const PROXY_QUIESCENCE_ATTEMPTS = 40;
const PROXY_QUIESCENCE_INTERVAL_MS = 50;
const HARD_CAP_AI_CREDITS = 10_000;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SAFE_TOKEN_PATTERN = /^[A-Za-z0-9_.:/+-]+$/;

export type GuardResultClassification =
  | 'local_guard_rejection'
  | 'upstream_http_403'
  | 'below_limit'
  | 'limit_not_configured'
  | 'indeterminate';

export type GuardResultFailureReason =
  | 'api_proxy_disabled'
  | 'proxy_startup_failure'
  | 'container_startup_failure'
  | 'proxy_reflect_unavailable'
  | 'missing_proxy_state'
  | 'malformed_proxy_reflect'
  | 'stale_proxy_reflect'
  | 'proxy_requests_in_flight'
  | 'proxy_state_unstable'
  | 'workflow_failure'
  | 'other_local_guard'
  | 'local_proxy_response'
  | 'threshold_reached_without_rejection'
  | 'guard_rejection_without_agent_failure';

type CleanupStatus = 'succeeded' | 'failed' | 'skipped';
export type GuardResultCapturePhase = 'post_agent' | 'startup_failure';

interface InvocationIdentity {
  id: string;
  github_run_id: string | null;
  github_run_attempt: string | null;
}

interface ProxyEventBase {
  event_id: string;
  sequence: number;
  occurred_at: string;
  kind: 'local_guard' | 'local_response' | 'upstream_response';
  status_code: number;
  provider: string;
  request_id: string | null;
}

interface LocalGuardEvent extends ProxyEventBase {
  kind: 'local_guard';
  type: string;
  total_ai_credits?: number;
  max_ai_credits?: number;
  hard_cap?: boolean;
}

interface UpstreamEvent extends ProxyEventBase {
  kind: 'upstream_response';
}

interface LocalResponseEvent extends ProxyEventBase {
  kind: 'local_response';
  type: string;
}

type TerminalEvent = LocalGuardEvent | LocalResponseEvent | UpstreamEvent;

interface ProxyEvidence {
  invocationTelemetry: {
    githubRunId: string | null;
    githubRunAttempt: string | null;
  };
  proxy: {
    instanceId: string;
    startedAt: string;
    version: string;
    snapshotAt: string;
    snapshotAgeMs: number;
  };
  aiCredits: {
    total: number;
    configuredMax: number | null;
    effectiveMax: number;
    hardCap: number;
  };
  requestGeneration: number;
  lastTerminalEvent: TerminalEvent | null;
  localGuardCount: number;
  upstreamHttp403Count: number;
  lastAiCreditsLimit: LocalGuardEvent | null;
  lastUpstreamHttp403: UpstreamEvent | null;
}

interface CaptureSuccess {
  ok: true;
  evidence: ProxyEvidence;
}

interface CaptureFailure {
  ok: false;
  reason: GuardResultFailureReason;
}

type CaptureResult = CaptureSuccess | CaptureFailure;

interface TrustedDockerControls {
  executable: string;
  host: string;
  controlDirectory: string;
}

export interface GuardResultRecord {
  schema_version: 1;
  result_type: 'awf_guard_result';
  classification: GuardResultClassification;
  reason: string;
  invocation: InvocationIdentity;
  agent_exit_code: number | null;
  cleanup: {
    status: CleanupStatus;
  };
  captured_at: string | null;
  emitted_at: string;
  proxy: {
    instance_id: string;
    version: string;
    started_at: string;
    snapshot_at: string;
    snapshot_age_ms: number;
  } | null;
  ai_credits: {
    total: number;
    configured_max: number | null;
    effective_max: number;
    hard_cap: number;
  } | null;
  terminal_event: TerminalEvent | null;
  local_guard_rejections: number | null;
  upstream_http_403: {
    count: number;
    last: UpstreamEvent | null;
  } | null;
}

export interface GuardResultSink {
  readonly invocationId: string;
  ready(): Promise<void>;
  emit(record: GuardResultRecord): Promise<void>;
  closeWithoutResult(): Promise<void>;
}

export interface GuardResultLifecycle {
  captureBeforeCleanup(
    workDir: string,
    phase: GuardResultCapturePhase,
    agentExitCode?: number | null,
  ): Promise<void>;
  markCleanupFailed(): void;
  verifyAfterCleanup(): Promise<void>;
  emitAfterCleanup(): Promise<void>;
}

interface FdValidationDependencies {
  fstatSync: (fd: number) => Pick<fs.Stats, 'isFIFO'>;
  readlinkSync: (targetPath: string) => string | Buffer;
  readFileSync: (targetPath: string, encoding: BufferEncoding) => string;
}

interface SinkDependencies extends FdValidationDependencies {
  closeSync: (fd: number) => void;
  randomUUID: () => `${string}-${string}-${string}-${string}-${string}`;
  spawn: typeof spawn;
}

interface ReporterDependencies {
  now: () => Date;
  resolveDockerExecutable: (
    config: WrapperConfig,
    environment: NodeJS.ProcessEnv,
  ) => string;
  resolveDockerHost: (
    config: WrapperConfig,
    environment: NodeJS.ProcessEnv,
  ) => string;
  createControlDirectory: (
    config: WrapperConfig,
    environment: NodeJS.ProcessEnv,
  ) => string;
  readProxyReflect: (workDir: string, dockerExecutable: string) => Promise<string>;
  verifyContainersRemoved: (dockerExecutable: string) => Promise<boolean>;
}

interface ReporterFactoryDependencies {
  reporter: ReporterDependencies;
  removeStaleAgentContainers: (
    dockerExecutable: string,
    dockerEnvironment: NodeJS.ProcessEnv,
  ) => Promise<void>;
  buildTrustedDockerEnvironment: (
    dockerExecutable: string,
    dockerHost: string,
    dockerHome: string,
  ) => NodeJS.ProcessEnv;
  assertGuardResultTrustBoundary: (
    config: WrapperConfig,
    environment: NodeJS.ProcessEnv,
  ) => void;
  removeControlDirectory: (controlDirectory: string) => void;
}

const defaultSinkDependencies: SinkDependencies = {
  fstatSync: (fd) => fs.fstatSync(fd),
  readlinkSync: (targetPath) => fs.readlinkSync(targetPath),
  readFileSync: (targetPath, encoding) => fs.readFileSync(targetPath, encoding),
  closeSync: fs.closeSync,
  randomUUID: crypto.randomUUID,
  spawn,
};

const REFLECT_SCRIPT = `
const http = require('http');
const limit = ${REFLECT_MAX_BYTES};
const req = http.get({
  host: '127.0.0.1',
  port: 10000,
  path: '/reflect',
  timeout: ${REFLECT_TIMEOUT_MS - 1000},
}, (res) => {
  if (res.statusCode !== 200) process.exit(2);
  const chunks = [];
  let size = 0;
  res.on('data', (chunk) => {
    size += chunk.length;
    if (size > limit) {
      req.destroy();
      process.exit(3);
    }
    chunks.push(chunk);
  });
  res.on('end', () => process.stdout.write(Buffer.concat(chunks)));
});
req.on('timeout', () => req.destroy(new Error('timeout')));
req.on('error', () => process.exit(4));
`.trim();

function optionalTelemetry(value: string | undefined): string | null {
  const normalized = value?.trim();
  if (!normalized || normalized.length > 128 || !SAFE_TOKEN_PATTERN.test(normalized)) {
    return null;
  }
  return normalized;
}

function configurationError(message: string): Error {
  return new Error(`Invalid ${GUARD_RESULT_FD_ENV}: ${message}`);
}

function isPathAncestorOrSame(ancestor: string, target: string): boolean {
  const normalized = ancestor.replace(/\/+$/, '') || '/';
  return normalized === '/'
    || target === normalized
    || target.startsWith(`${normalized}/`);
}

function pathsOverlap(left: string, right: string): boolean {
  return isPathAncestorOrSame(left, right)
    || isPathAncestorOrSame(right, left);
}

interface DockerPathDependencies {
  accessSync: (candidate: string, mode?: number) => void;
  realpathSync: (candidate: string) => string;
  statSync: (
    candidate: string,
  ) => Pick<fs.Stats, 'isFile' | 'isSocket' | 'uid' | 'mode'>;
  getRealUserHome: () => string;
  cwd: () => string;
  tmpdir: () => string;
}

const defaultDockerPathDependencies: DockerPathDependencies = {
  accessSync: (candidate, mode) => fs.accessSync(candidate, mode),
  realpathSync: (candidate) => fs.realpathSync(candidate),
  statSync: (candidate) => fs.statSync(candidate),
  getRealUserHome,
  cwd: process.cwd,
  tmpdir: os.tmpdir,
};

export type GuardResultDockerHost =
  | { kind: 'unix'; value: string; socketPath: string }
  | { kind: 'tcp'; value: string; hostname: 'localhost' | '127.0.0.1'; port: number };

function containsAsciiControl(value: string, includeSpace: boolean): boolean {
  return [...value].some((character) => {
    const code = character.charCodeAt(0);
    return code < (includeSpace ? 33 : 32) || code === 127;
  });
}

export function parseGuardResultDockerHost(value: string): GuardResultDockerHost {
  if (!value
    || value.startsWith('-')
    || containsAsciiControl(value, true)
    || value.includes('%')
    || value.includes('\\')
    || value.includes('?')
    || value.includes('#')) {
    throw new Error('Docker host contains an empty, option-like, encoded, whitespace, control, query, or fragment value');
  }

  const unixMatch = value.match(/^unix:\/\/(\/[^:]+)$/);
  if (unixMatch) {
    const socketPath = unixMatch[1];
    if (path.posix.normalize(socketPath) !== socketPath
      || socketPath.endsWith('/')) {
      throw new Error('Docker unix socket path must be canonical');
    }
    return { kind: 'unix', value, socketPath };
  }

  const tcpMatch = value.match(/^tcp:\/\/(localhost|127\.0\.0\.1):([1-9][0-9]{0,4})$/);
  if (tcpMatch) {
    const port = Number(tcpMatch[2]);
    if (port > 65535) {
      throw new Error('Docker TCP port is outside the valid range');
    }
    return {
      kind: 'tcp',
      value,
      hostname: tcpMatch[1] as 'localhost' | '127.0.0.1',
      port,
    };
  }

  throw new Error(
    'Docker host must be unix:///absolute/path or tcp://localhost:PORT or tcp://127.0.0.1:PORT',
  );
}

function canonicalizeForComparison(
  candidate: string,
  dependencies: DockerPathDependencies,
): string {
  try {
    return dependencies.realpathSync(candidate);
  } catch {
    return path.resolve(candidate);
  }
}

function buildAgentWritableRoots(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv,
  dependencies: DockerPathDependencies,
): string[] {
  const roots = [
    '/tmp',
    dependencies.tmpdir(),
    config.workDir,
    config.sessionStateDir,
    environment.GITHUB_WORKSPACE || dependencies.cwd(),
    dependencies.getRealUserHome(),
  ].filter((entry): entry is string => Boolean(entry));

  for (const mount of config.volumeMounts ?? []) {
    const parts = mount.split(':');
    const mode = parts[2] || 'rw';
    if (mode !== 'ro' && parts[0]) {
      roots.push(parts[0]);
    }
  }
  return roots.map((root) => canonicalizeForComparison(root, dependencies));
}

function buildAgentVisibleRoots(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv,
  dependencies: DockerPathDependencies,
): string[] {
  const roots = [
    ...systemDirectories(false),
    ...systemDirectories(true),
    ...etcAllowlist(),
    '/tmp',
    config.workDir,
    config.sessionStateDir,
    config.runnerToolCachePath,
    config.chrootBinariesSourcePath,
    environment.GITHUB_WORKSPACE || dependencies.cwd(),
    dependencies.getRealUserHome(),
    ...HOME_TOOL_PATHS.map((toolPath) =>
      path.join(dependencies.getRealUserHome(), toolPath)),
    ...(config.volumeMounts ?? []).map((mount) => mount.split(':', 1)[0]),
  ].filter((entry): entry is string => Boolean(entry));
  return roots.map((root) => canonicalizeForComparison(root, dependencies));
}

export function resolveTrustedDockerHost(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: DockerPathDependencies = defaultDockerPathDependencies,
): string {
  const configured = config.awfDockerHost || 'unix:///var/run/docker.sock';
  const parsed = parseGuardResultDockerHost(configured);
  if (parsed.kind === 'tcp') {
    throw new Error(
      'Invalid AWF guard-result configuration: a TCP Docker endpoint cannot be proven unreachable from the agent',
    );
  }

  const visibleRoots = buildAgentVisibleRoots(config, environment, dependencies);
  const lexicalSocketPath = path.resolve(parsed.socketPath);
  if (visibleRoots.some((root) => isPathAncestorOrSame(root, lexicalSocketPath))) {
    throw new Error(
      `Invalid AWF guard-result configuration: Docker socket is inside an agent-visible path: ${lexicalSocketPath}`,
    );
  }

  let socketPath: string;
  try {
    socketPath = dependencies.realpathSync(parsed.socketPath);
  } catch {
    throw new Error(
      `Invalid AWF guard-result configuration: Docker socket does not resolve: ${parsed.socketPath}`,
    );
  }
  const socketStats = dependencies.statSync(socketPath);
  if (!socketStats.isSocket()) {
    throw new Error(
      `Invalid AWF guard-result configuration: Docker endpoint is not a Unix socket: ${socketPath}`,
    );
  }
  if (isPathAncestorOrSame('/proc', socketPath)
    || visibleRoots.some((root) => isPathAncestorOrSame(root, socketPath))) {
    throw new Error(
      `Invalid AWF guard-result configuration: Docker socket resolves through an agent-controlled path: ${socketPath}`,
    );
  }
  return `unix://${socketPath}`;
}

export function buildTrustedDockerEnvironment(
  dockerExecutable: string,
  dockerHost: string,
  dockerHome: string,
): NodeJS.ProcessEnv {
  const homeStats = fs.lstatSync(dockerHome);
  const canonicalDockerHome = fs.realpathSync(dockerHome);
  if (!homeStats.isDirectory()
    || homeStats.isSymbolicLink()
    || canonicalDockerHome !== path.resolve(dockerHome)
    || (homeStats.mode & 0o077) !== 0) {
    throw new Error(
      'Invalid AWF guard-result configuration: protected Docker home is not a private directory',
    );
  }
  const searchDirectories = [
    path.dirname(dockerExecutable),
    '/usr/local/sbin',
    '/usr/local/bin',
    '/usr/sbin',
    '/usr/bin',
    '/sbin',
    '/bin',
  ];
  return {
    HOME: canonicalDockerHome,
    PATH: [...new Set(searchDirectories)].join(path.delimiter),
    DOCKER_HOST: dockerHost,
  };
}

export function createGuardResultControlDirectory(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv = process.env,
): string {
  const candidateRoots = [
    environment.RUNNER_TEMP,
    environment.XDG_RUNTIME_DIR,
  ].filter((value): value is string => Boolean(value));
  const effectiveHome = getRealUserHome();
  const visibleRoots = [
    ...systemDirectories(false),
    ...systemDirectories(true),
    ...etcAllowlist(),
    '/tmp',
    environment.GITHUB_WORKSPACE || process.cwd(),
    config.sessionStateDir,
    config.runnerToolCachePath,
    config.chrootBinariesSourcePath,
    ...HOME_TOOL_PATHS.map((toolPath) => path.join(effectiveHome, toolPath)),
    ...(config.volumeMounts ?? []).map((mount) => mount.split(':', 1)[0]),
  ].filter((value): value is string => Boolean(value))
    .map((value) => canonicalizeForComparison(value, defaultDockerPathDependencies));

  for (const candidateRoot of candidateRoots) {
    if (!path.isAbsolute(candidateRoot)) continue;
    let canonicalRoot: string;
    try {
      canonicalRoot = fs.realpathSync(candidateRoot);
    } catch {
      continue;
    }
    if (visibleRoots.some((visibleRoot) =>
      isPathAncestorOrSame(visibleRoot, canonicalRoot))) {
      continue;
    }
    const directory = path.join(canonicalRoot, 'awf-guard-control-v1');
    try {
      fs.mkdirSync(directory, { mode: 0o700 });
    } catch {
      throw new Error(
        `Invalid AWF guard-result configuration: another guarded invocation or stale lock exists at ${directory}`,
      );
    }
    const canonicalDirectory = fs.realpathSync(directory);
    if (!isPathAncestorOrSame(canonicalRoot, canonicalDirectory)
      || visibleRoots.some((visibleRoot) =>
        pathsOverlap(visibleRoot, canonicalDirectory))) {
      fs.rmSync(directory, { recursive: true, force: true });
      throw new Error(
        'Invalid AWF guard-result configuration: protected control directory escaped its trusted root',
      );
    }
    return canonicalDirectory;
  }
  throw new Error(
    'Invalid AWF guard-result configuration: no host-only control directory is available',
  );
}

export function resolveTrustedDockerExecutable(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: DockerPathDependencies = defaultDockerPathDependencies,
): string {
  const searchPath = environment.PATH;
  if (!searchPath) {
    throw new Error('Invalid AWF guard-result configuration: PATH is empty; cannot resolve Docker safely');
  }

  const writableRoots = buildAgentWritableRoots(config, environment, dependencies);
  for (const entry of searchPath.split(path.delimiter)) {
    const directory = entry ? path.resolve(entry) : dependencies.cwd();
    const candidate = path.join(directory, 'docker');
    try {
      dependencies.accessSync(candidate, fs.constants.X_OK);
    } catch {
      continue;
    }

    const executable = dependencies.realpathSync(candidate);
    const stats = dependencies.statSync(executable);
    if (!stats.isFile()) {
      throw new Error(`Invalid AWF guard-result configuration: Docker executable is not a regular file: ${executable}`);
    }
    if (stats.uid !== 0 || (stats.mode & 0o022) !== 0) {
      throw new Error(
        `Invalid AWF guard-result configuration: Docker executable must be root-owned and not group/world-writable: ${executable}`,
      );
    }
    if (writableRoots.some((root) => isPathAncestorOrSame(root, executable))) {
      throw new Error(
        `Invalid AWF guard-result configuration: Docker executable resolves inside an agent-writable path: ${executable}`,
      );
    }
    return executable;
  }

  throw new Error('Invalid AWF guard-result configuration: no executable Docker CLI found on PATH');
}

/**
 * Reject configurations that give the untrusted agent control over the host
 * process namespace or the Docker daemon that owns the authoritative proxy.
 */
export function assertGuardResultTrustBoundary(
  config: WrapperConfig,
  environment: NodeJS.ProcessEnv = process.env,
): void {
  if (config.enableDind) {
    throw new Error(
      'Invalid AWF guard-result configuration: --enable-dind gives the agent control of the proxy container',
    );
  }
  if (config.containerRuntime === 'sbx'
    || config.containerRuntime === 'cloud-hypervisor') {
    throw new Error(
      'Invalid AWF guard-result configuration: external agent runtimes are not supported by the host guard-result trust boundary',
    );
  }
  if (config.dockerHostPathPrefix || config.runnerTopology === 'arc-dind') {
    throw new Error(
      'Invalid AWF guard-result configuration: split-filesystem Docker topology is not supported by this trust boundary',
    );
  }

  let envFile: Record<string, string> = {};
  if (config.envFile) {
    envFile = readEnvFile(config.envFile);
  }
  const agentDockerHost = config.additionalEnv?.DOCKER_HOST?.trim()
    || envFile.DOCKER_HOST?.trim()
    || environment.DOCKER_HOST?.trim();
  if (agentDockerHost) {
    throw new Error(
      'Invalid AWF guard-result configuration: DOCKER_HOST passthrough could give the agent control of the proxy container',
    );
  }

  for (const name of [
    'DOCKER_CONTEXT',
    'DOCKER_CONFIG',
    'DOCKER_TLS',
    'DOCKER_TLS_VERIFY',
    'DOCKER_CERT_PATH',
    'DOCKER_CLI_PLUGIN_EXTRA_DIRS',
  ]) {
    const value = config.additionalEnv?.[name]?.trim()
      || envFile[name]?.trim()
      || environment[name]?.trim();
    if (value) {
      throw new Error(
        `Invalid AWF guard-result configuration: ${name} is incompatible with the frozen Docker control path`,
      );
    }
  }
  const composeOverrideNames = new Set([
    ...Object.keys(environment),
    ...Object.keys(envFile),
    ...Object.keys(config.additionalEnv ?? {}),
  ].filter((name) => name.startsWith('COMPOSE_')));
  for (const name of composeOverrideNames) {
    const value = config.additionalEnv?.[name]?.trim()
      || envFile[name]?.trim()
      || environment[name]?.trim();
    if (value) {
      throw new Error(
        `Invalid AWF guard-result configuration: ${name} is incompatible with the frozen Docker control path`,
      );
    }
  }

  if (config.enableHostAccess
    || config.localhostDetected
    || config.allowHostPorts
    || config.allowHostServicePorts) {
    throw new Error(
      'Invalid AWF guard-result configuration: host access cannot be proven free of container-runtime control endpoints',
    );
  }

  let configuredDockerSocketPath: string | undefined;
  if (config.awfDockerHost) {
    let dockerHost: GuardResultDockerHost;
    try {
      dockerHost = parseGuardResultDockerHost(config.awfDockerHost);
    } catch (error) {
      throw new Error(
        `Invalid AWF guard-result configuration: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
    if (dockerHost.kind === 'tcp') {
      throw new Error(
        'Invalid AWF guard-result configuration: a TCP Docker endpoint cannot be proven unreachable from the agent',
      );
    }

    const socketPath = canonicalizeForComparison(
      dockerHost.socketPath,
      defaultDockerPathDependencies,
    );
    configuredDockerSocketPath = socketPath;
    if (isPathAncestorOrSame('/proc', socketPath)) {
      throw new Error(
        `Invalid AWF guard-result configuration: Docker socket resolves through host procfs: ${socketPath}`,
      );
    }
    const writableRoots = buildAgentWritableRoots(
      config,
      environment,
      defaultDockerPathDependencies,
    );
    if (writableRoots.some((root) => isPathAncestorOrSame(root, socketPath))) {
      throw new Error(
        `Invalid AWF guard-result configuration: Docker socket is inside an agent-writable path: ${socketPath}`,
      );
    }
  }

  const protectedHostPaths = [
    '/proc',
    '/var/run/docker.sock',
    '/run/docker.sock',
    '/run/containerd/containerd.sock',
    '/run/podman/podman.sock',
    path.join(getRealUserHome(), '.docker'),
    ...(configuredDockerSocketPath ? [configuredDockerSocketPath] : []),
  ];
  const workspacePath = path.resolve(environment.GITHUB_WORKSPACE || process.cwd());
  const defaultDockerConfigPath = path.resolve(getRealUserHome(), '.docker');
  if (isPathAncestorOrSame(workspacePath, defaultDockerConfigPath)) {
    throw new Error(
      'Invalid AWF guard-result configuration: workspace exposes the Docker CLI configuration to the agent',
    );
  }
  for (const mount of config.volumeMounts ?? []) {
    const source = mount.split(':', 1)[0];
    let sourceStats: fs.Stats;
    try {
      sourceStats = fs.lstatSync(source);
    } catch {
      throw new Error(
        `Invalid AWF guard-result configuration: cannot inspect custom mount source ${source}`,
      );
    }
    if (sourceStats.isSymbolicLink()) {
      throw new Error(
        `Invalid AWF guard-result configuration: symlink-backed custom mount source ${source} is not supported`,
      );
    }
  }
  const canonicalWorkDir = canonicalizeForComparison(
    config.workDir,
    defaultDockerPathDependencies,
  );
  const agentVisibleSources = [
    ['workspace', workspacePath],
    ['session state', config.sessionStateDir],
    ...(config.volumeMounts ?? []).map((mount) => [
      'custom mount',
      mount.split(':', 1)[0],
    ]),
  ] as Array<[string, string | undefined]>;
  for (const [label, source] of agentVisibleSources) {
    if (!source) continue;
    const canonicalSource = canonicalizeForComparison(
      source,
      defaultDockerPathDependencies,
    );
    const aliasesWorkDir = label === 'custom mount'
      ? pathsOverlap(canonicalSource, canonicalWorkDir)
      : isPathAncestorOrSame(canonicalSource, canonicalWorkDir);
    if (aliasesWorkDir) {
      throw new Error(
        `Invalid AWF guard-result configuration: ${label} source ${source} aliases the protected AWF work directory`,
      );
    }
  }
  for (const [label, source] of [
    ['workspace', workspacePath],
    ['session state', config.sessionStateDir],
  ] as Array<[string, string | undefined]>) {
    if (!source) continue;
    const canonicalSource = canonicalizeForComparison(
      source,
      defaultDockerPathDependencies,
    );
    if (protectedHostPaths.some((target) =>
      pathsOverlap(canonicalSource, target))) {
      throw new Error(
        `Invalid AWF guard-result configuration: ${label} source ${source} exposes a protected host control path`,
      );
    }
  }
  for (const mount of config.volumeMounts ?? []) {
    const source = mount.split(':', 1)[0].replace(/\/+$/, '') || '/';
    if (protectedHostPaths.some((target) => pathsOverlap(source, target))) {
      throw new Error(
        `Invalid AWF guard-result configuration: custom mount source ${source} exposes a protected host control path`,
      );
    }
    let canonicalSource: string;
    try {
      canonicalSource = fs.realpathSync(source);
    } catch {
      throw new Error(
        `Invalid AWF guard-result configuration: cannot canonicalize custom mount source ${source}`,
      );
    }
    if (protectedHostPaths.some((target) =>
      pathsOverlap(canonicalSource, target))) {
      throw new Error(
        `Invalid AWF guard-result configuration: custom mount source ${source} exposes a protected host control path`,
      );
    }
  }
}

export function validateAnonymousPipeFd(
  fd: number,
  dependencies: FdValidationDependencies = defaultSinkDependencies,
): void {
  if (!Number.isSafeInteger(fd) || fd < 3) {
    throw configurationError('expected an inherited descriptor number of 3 or greater');
  }

  let stats: Pick<fs.Stats, 'isFIFO'>;
  try {
    stats = dependencies.fstatSync(fd);
  } catch {
    throw configurationError('descriptor is not open');
  }
  if (!stats.isFIFO()) {
    throw configurationError('only an anonymous pipe is accepted; files, sockets, and terminals are rejected');
  }

  let target: string | Buffer;
  try {
    target = dependencies.readlinkSync(`/proc/self/fd/${fd}`);
  } catch {
    throw configurationError('anonymous-pipe verification requires Linux /proc');
  }
  const normalizedTarget = Buffer.isBuffer(target) ? target.toString('utf8') : target;
  if (!/^pipe:\[[0-9]+\]$/.test(normalizedTarget)) {
    throw configurationError('named FIFOs and filesystem-backed descriptors are rejected');
  }

  let fdInfo: string;
  try {
    fdInfo = dependencies.readFileSync(`/proc/self/fdinfo/${fd}`, 'utf8');
  } catch {
    throw configurationError('cannot verify descriptor access mode');
  }
  const flagsMatch = fdInfo.match(/^flags:\s*([0-7]+)$/m);
  if (!flagsMatch) {
    throw configurationError('descriptor access mode is missing');
  }
  const accessMode = Number.parseInt(flagsMatch[1], 8) & 0o3;
  if (accessMode !== 0o1 && accessMode !== 0o2) {
    throw configurationError('descriptor is not writable');
  }
}

class AnonymousPipeGuardResultSink implements GuardResultSink {
  readonly invocationId: string;
  private readonly writer: ChildProcess;
  private readonly completion: Promise<{ code: number | null; ack: string }>;
  private readonly readiness: Promise<void>;
  private used = false;

  constructor(fd: number, dependencies: SinkDependencies) {
    validateAnonymousPipeFd(fd, dependencies);
    this.invocationId = dependencies.randomUUID();

    const packaged = Object.prototype.hasOwnProperty.call(process, 'pkg');
    const writerArgs = packaged
      ? [INTERNAL_GUARD_RESULT_WRITER_ARG]
      : [process.argv[1], INTERNAL_GUARD_RESULT_WRITER_ARG];
    this.writer = dependencies.spawn(process.execPath, writerArgs, {
      env: {},
      stdio: ['pipe', 'pipe', 'pipe', fd],
    });
    dependencies.closeSync(fd);

    let ack = '';
    this.readiness = new Promise((resolve, reject) => {
      this.writer.stdout?.on('data', (chunk: Buffer) => {
        ack += chunk.toString('utf8');
        if (ack.startsWith('ready\n')) resolve();
      });
      this.writer.once('error', reject);
      this.writer.once('close', (code) => {
        if (!ack.startsWith('ready\n')) {
          reject(new Error(`AWF guard-result writer exited before readiness (${code ?? 'signal'})`));
        }
      });
    });
    this.completion = new Promise((resolve, reject) => {
      this.writer.once('error', reject);
      this.writer.once('close', (code) => resolve({ code, ack }));
    });
  }

  async ready(): Promise<void> {
    await this.readiness;
  }

  async emit(record: GuardResultRecord): Promise<void> {
    if (this.used) {
      throw new Error('AWF guard-result channel already completed');
    }
    this.used = true;

    const payload = Buffer.from(`${JSON.stringify(record)}\n`, 'utf8');
    if (payload.length > GUARD_RESULT_MAX_BYTES) {
      this.writer.stdin?.destroy();
      throw new Error(`AWF guard-result record exceeds ${GUARD_RESULT_MAX_BYTES}-byte atomic pipe bound`);
    }
    if (!this.writer.stdin) {
      throw new Error('AWF guard-result writer control pipe is unavailable');
    }
    this.writer.stdin.end(payload);

    const { code, ack } = await this.completion;
    if (code !== 0 || ack !== 'ready\nok\n') {
      throw new Error('AWF guard-result atomic pipe write failed');
    }
  }

  async closeWithoutResult(): Promise<void> {
    if (this.used) return;
    this.used = true;
    this.writer.stdin?.end();
    await this.completion;
  }
}

export function createGuardResultSinkFromEnvironment(
  environment: NodeJS.ProcessEnv = process.env,
  dependencies: SinkDependencies = defaultSinkDependencies,
): GuardResultSink | undefined {
  const rawFd = environment[GUARD_RESULT_FD_ENV];
  if (rawFd === undefined) {
    return undefined;
  }

  delete environment[GUARD_RESULT_FD_ENV];
  if (!/^[0-9]+$/.test(rawFd)) {
    throw configurationError('expected a decimal descriptor number');
  }
  return new AnonymousPipeGuardResultSink(Number(rawFd), dependencies);
}

export async function readApiProxyReflect(
  _workDir: string,
  dockerExecutable: string,
): Promise<string> {
  const result = await execa(
    dockerExecutable,
    ['exec', API_PROXY_CONTAINER_NAME, 'node', '-e', REFLECT_SCRIPT],
    {
      env: getLocalDockerEnv(),
      extendEnv: false,
      encoding: 'utf8',
      reject: false,
      timeout: REFLECT_TIMEOUT_MS,
      maxBuffer: REFLECT_MAX_BYTES,
    },
  );
  if (result.exitCode !== 0 || result.timedOut) {
    throw new Error('api-proxy reflect unavailable');
  }
  return result.stdout;
}

async function verifyAwfContainersRemoved(
  dockerExecutable: string,
): Promise<boolean> {
  const results = await Promise.all([
    API_PROXY_CONTAINER_NAME,
    AGENT_CONTAINER_NAME,
    IPTABLES_INIT_CONTAINER_NAME,
    SQUID_CONTAINER_NAME,
  ].map((containerName) => execa(
    dockerExecutable,
    ['ps', '-aq', '--filter', `name=^/${containerName}$`],
    {
      env: getLocalDockerEnv(),
      extendEnv: false,
      reject: false,
      timeout: REFLECT_TIMEOUT_MS,
    },
  )));
  return results.every(
    (result) => result.exitCode === 0 && result.stdout.trim() === '',
  );
}

async function removeStaleAgentContainers(
  dockerExecutable: string,
  dockerEnvironment: NodeJS.ProcessEnv,
): Promise<void> {
  for (const containerName of [
    AGENT_CONTAINER_NAME,
    IPTABLES_INIT_CONTAINER_NAME,
  ]) {
    const listed = await execa(
      dockerExecutable,
      ['ps', '-aq', '--filter', `name=^/${containerName}$`],
      {
        env: dockerEnvironment,
        extendEnv: false,
        reject: false,
        timeout: REFLECT_TIMEOUT_MS,
      },
    );
    if (listed.exitCode !== 0) {
      throw new Error('Unable to verify stale guarded agent containers');
    }
    const ids = listed.stdout.split('\n').map((id) => id.trim()).filter(Boolean);
    if (!ids.every((id) => /^[0-9a-f]{12,64}$/i.test(id))) {
      throw new Error('Docker returned malformed stale container identifiers');
    }
    if (ids.length > 0) {
      const removed = await execa(
        dockerExecutable,
        ['rm', '-f', ...ids],
        {
          env: dockerEnvironment,
          extendEnv: false,
          reject: false,
          timeout: REFLECT_TIMEOUT_MS,
        },
      );
      if (removed.exitCode !== 0) {
        throw new Error(`Unable to remove stale guarded container ${containerName}`);
      }
    }
  }
}

const defaultReporterDependencies: ReporterDependencies = {
  now: () => new Date(),
  resolveDockerExecutable: resolveTrustedDockerExecutable,
  resolveDockerHost: resolveTrustedDockerHost,
  createControlDirectory: createGuardResultControlDirectory,
  readProxyReflect: readApiProxyReflect,
  verifyContainersRemoved: verifyAwfContainersRemoved,
};

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function finiteNumber(value: unknown, minimum: number): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= minimum;
}

function positiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function nonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function parseTimestamp(value: unknown): { text: string; time: number } | null {
  if (typeof value !== 'string') return null;
  const time = Date.parse(value);
  if (!Number.isFinite(time) || new Date(time).toISOString() !== value) return null;
  return { text: value, time };
}

function safeString(value: unknown, maxLength: number): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= maxLength
    && !containsAsciiControl(value, false);
}

function nullableSafeToken(value: unknown, maxLength: number): value is string | null {
  return value === null
    || (safeString(value, maxLength) && SAFE_TOKEN_PATTERN.test(value));
}

function equalNumber(left: number, right: number): boolean {
  return Math.abs(left - right) <= 0.000001;
}

function parseTerminalEvent(
  value: unknown,
  proxyStartedAt: number,
  snapshotAt: number,
): TerminalEvent | null | undefined {
  if (value === null) return null;
  if (!isObject(value)
    || !safeString(value.event_id, 36)
    || !UUID_PATTERN.test(value.event_id)
    || !positiveInteger(value.sequence)
    || !safeString(value.kind, 32)
    || (value.kind !== 'local_guard'
      && value.kind !== 'local_response'
      && value.kind !== 'upstream_response')
    || !positiveInteger(value.status_code)
    || value.status_code < 100
    || value.status_code > 599
    || !safeString(value.provider, 40)
    || !SAFE_TOKEN_PATTERN.test(value.provider)
    || !nullableSafeToken(value.request_id, 128)) {
    return undefined;
  }

  const occurredAt = parseTimestamp(value.occurred_at);
  if (!occurredAt || occurredAt.time < proxyStartedAt || occurredAt.time > snapshotAt + MAX_CLOCK_SKEW_MS) {
    return undefined;
  }

  const base: ProxyEventBase = {
    event_id: value.event_id,
    sequence: value.sequence,
    occurred_at: occurredAt.text,
    kind: value.kind,
    status_code: value.status_code,
    provider: value.provider,
    request_id: value.request_id,
  };
  if (value.kind === 'upstream_response') {
    return base as UpstreamEvent;
  }
  if (!safeString(value.type, 80) || !SAFE_TOKEN_PATTERN.test(value.type)) {
    return undefined;
  }
  if (value.kind === 'local_response') {
    return {
      ...base,
      kind: 'local_response',
      type: value.type,
    };
  }

  const local: LocalGuardEvent = {
    ...base,
    kind: 'local_guard',
    type: value.type,
  };
  if (value.type === 'ai_credits_limit_exceeded') {
    if (!finiteNumber(value.total_ai_credits, 0)
      || !finiteNumber(value.max_ai_credits, Number.MIN_VALUE)
      || typeof value.hard_cap !== 'boolean') {
      return undefined;
    }
    local.total_ai_credits = value.total_ai_credits;
    local.max_ai_credits = value.max_ai_credits;
    local.hard_cap = value.hard_cap;
  }
  return local;
}

function parseCapture(
  raw: string,
  invocationId: string,
  expectedConfiguredMax: number | null,
  now: Date,
): CaptureResult {
  let reflect: unknown;
  try {
    reflect = JSON.parse(raw);
  } catch {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (!isObject(reflect)) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (!isObject(reflect.guard_result) || !isObject(reflect.ai_credits)) {
    return { ok: false, reason: 'missing_proxy_state' };
  }

  const guard = reflect.guard_result;
  const credits = reflect.ai_credits;
  if (guard.schema_version !== GUARD_RESULT_SCHEMA_VERSION
    || !isObject(guard.invocation)
    || !safeString(guard.invocation.id, 36)
    || !UUID_PATTERN.test(guard.invocation.id)
    || !nullableSafeToken(guard.invocation.github_run_id, 128)
    || !nullableSafeToken(guard.invocation.github_run_attempt, 128)
    || !isObject(guard.proxy)
    || !safeString(guard.proxy.instance_id, 36)
    || !UUID_PATTERN.test(guard.proxy.instance_id)
    || !safeString(guard.proxy.version, 128)
    || !isObject(guard.local_guard_rejections)
    || !isObject(guard.requests)
    || !isObject(guard.local_guard_rejections.by_type)
    || !isObject(guard.upstream_http_403)
    || !nonNegativeInteger(guard.local_guard_rejections.count)
    || !nonNegativeInteger(guard.requests.generation)
    || !nonNegativeInteger(guard.requests.active)
    || guard.requests.active > guard.requests.generation
    || !nonNegativeInteger(guard.upstream_http_403.count)
    || !finiteNumber(credits.total, 0)
    || !(credits.configured_max === null || finiteNumber(credits.configured_max, Number.MIN_VALUE))
    || !finiteNumber(credits.effective_max, Number.MIN_VALUE)
    || credits.hard_cap !== HARD_CAP_AI_CREDITS) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (guard.requests.active > 0) {
    return { ok: false, reason: 'proxy_requests_in_flight' };
  }

  if (guard.invocation.id !== invocationId
    || (expectedConfiguredMax === null && credits.configured_max !== null)
    || (expectedConfiguredMax !== null
      && (credits.configured_max === null || !equalNumber(credits.configured_max, expectedConfiguredMax)))) {
    return { ok: false, reason: 'stale_proxy_reflect' };
  }
  const expectedEffectiveMax = Math.min(expectedConfiguredMax ?? HARD_CAP_AI_CREDITS, HARD_CAP_AI_CREDITS);
  if (!equalNumber(credits.effective_max, expectedEffectiveMax)) {
    return { ok: false, reason: 'stale_proxy_reflect' };
  }

  let localGuardTypeCount = 0;
  for (const count of Object.values(guard.local_guard_rejections.by_type)) {
    if (!nonNegativeInteger(count)) {
      return { ok: false, reason: 'malformed_proxy_reflect' };
    }
    localGuardTypeCount += count;
  }
  if (localGuardTypeCount !== guard.local_guard_rejections.count) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }

  const proxyStartedAt = parseTimestamp(guard.proxy.started_at);
  const snapshotAt = parseTimestamp(guard.snapshot_at);
  if (!proxyStartedAt || !snapshotAt || proxyStartedAt.time > snapshotAt.time) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  const snapshotAgeMs = now.getTime() - snapshotAt.time;
  if (snapshotAgeMs > MAX_SNAPSHOT_AGE_MS || snapshotAgeMs < -MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: 'stale_proxy_reflect' };
  }

  const lastTerminalEvent = parseTerminalEvent(
    guard.last_terminal_event,
    proxyStartedAt.time,
    snapshotAt.time,
  );
  const lastLocalGuard = parseTerminalEvent(
    guard.local_guard_rejections.last,
    proxyStartedAt.time,
    snapshotAt.time,
  );
  const lastAiCreditsLimit = parseTerminalEvent(
    guard.local_guard_rejections.last_ai_credits_limit_exceeded,
    proxyStartedAt.time,
    snapshotAt.time,
  );
  const lastUpstreamHttp403 = parseTerminalEvent(
    guard.upstream_http_403.last,
    proxyStartedAt.time,
    snapshotAt.time,
  );
  if (lastTerminalEvent === undefined
    || lastLocalGuard === undefined
    || lastAiCreditsLimit === undefined
    || lastUpstreamHttp403 === undefined
    || (lastLocalGuard !== null && lastLocalGuard.kind !== 'local_guard')
    || (lastAiCreditsLimit !== null
      && (lastAiCreditsLimit.kind !== 'local_guard'
        || lastAiCreditsLimit.type !== 'ai_credits_limit_exceeded'))
    || (lastUpstreamHttp403 !== null
      && (lastUpstreamHttp403.kind !== 'upstream_response'
        || lastUpstreamHttp403.status_code !== 403))
    || (guard.local_guard_rejections.count === 0) !== (lastLocalGuard === null)
    || (guard.upstream_http_403.count === 0) !== (lastUpstreamHttp403 === null)) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }

  if (lastTerminalEvent?.kind === 'local_guard'
    && lastLocalGuard?.event_id !== lastTerminalEvent.event_id) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (lastTerminalEvent?.kind === 'local_guard'
    && lastTerminalEvent.type === 'ai_credits_limit_exceeded'
    && (lastAiCreditsLimit === null
      || lastAiCreditsLimit.event_id !== lastTerminalEvent.event_id)) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (lastTerminalEvent?.kind === 'upstream_response'
    && lastTerminalEvent.status_code === 403
    && lastUpstreamHttp403?.event_id !== lastTerminalEvent.event_id) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  const priorEvents: TerminalEvent[] = [];
  if (lastLocalGuard) priorEvents.push(lastLocalGuard);
  if (lastAiCreditsLimit) priorEvents.push(lastAiCreditsLimit);
  if (lastUpstreamHttp403) priorEvents.push(lastUpstreamHttp403);
  if ((priorEvents.length > 0 && lastTerminalEvent === null)
    || (lastTerminalEvent !== null
      && priorEvents.some((event) => (
        event.sequence > lastTerminalEvent.sequence
        || (event.sequence === lastTerminalEvent.sequence
          && event.event_id !== lastTerminalEvent.event_id)
      )))) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }

  const aiCreditsEvent = lastAiCreditsLimit as LocalGuardEvent | null;
  const aiCreditsGuardCount =
    guard.local_guard_rejections.by_type.ai_credits_limit_exceeded;
  if ((aiCreditsEvent === null) !== (aiCreditsGuardCount === undefined || aiCreditsGuardCount === 0)) {
    return { ok: false, reason: 'malformed_proxy_reflect' };
  }
  if (aiCreditsEvent) {
    if (aiCreditsEvent.total_ai_credits === undefined
      || aiCreditsEvent.max_ai_credits === undefined
      || !equalNumber(aiCreditsEvent.max_ai_credits, credits.effective_max)
      || aiCreditsEvent.total_ai_credits < aiCreditsEvent.max_ai_credits
      || credits.total < aiCreditsEvent.total_ai_credits
      || (lastTerminalEvent?.event_id === aiCreditsEvent.event_id
        && !equalNumber(aiCreditsEvent.total_ai_credits, credits.total))) {
      return { ok: false, reason: 'malformed_proxy_reflect' };
    }
  }

  return {
    ok: true,
    evidence: {
      invocationTelemetry: {
        githubRunId: guard.invocation.github_run_id,
        githubRunAttempt: guard.invocation.github_run_attempt,
      },
      proxy: {
        instanceId: guard.proxy.instance_id,
        startedAt: proxyStartedAt.text,
        version: guard.proxy.version,
        snapshotAt: snapshotAt.text,
        snapshotAgeMs,
      },
      aiCredits: {
        total: credits.total,
        configuredMax: credits.configured_max,
        effectiveMax: credits.effective_max,
        hardCap: credits.hard_cap,
      },
      requestGeneration: guard.requests.generation,
      lastTerminalEvent,
      localGuardCount: guard.local_guard_rejections.count,
      upstreamHttp403Count: guard.upstream_http_403.count,
      lastAiCreditsLimit: aiCreditsEvent,
      lastUpstreamHttp403: lastUpstreamHttp403 as UpstreamEvent | null,
    },
  };
}

export class GuardResultReporter {
  readonly invocationId: string;
  private readonly invocation: InvocationIdentity;
  private readonly apiProxyEnabled: boolean;
  private readonly expectedConfiguredMax: number | null;
  private readonly sink: GuardResultSink;
  private readonly dependencies: ReporterDependencies;
  readonly trustedDockerExecutable: string | null;
  readonly trustedDockerHost: string | null;
  readonly trustedControlDirectory: string | null;
  private readonly keepContainers: boolean;
  private capture: CaptureResult | undefined;
  private capturedAt: string | null = null;
  private agentExitCode: number | null = null;
  private cleanupStatus: CleanupStatus;
  private workflowFailure: GuardResultFailureReason | null = null;
  private emitted = false;
  private exitCleanupHandler: (() => void) | undefined;

  constructor(
    config: WrapperConfig,
    sink: GuardResultSink,
    environment: NodeJS.ProcessEnv = process.env,
    dependencies: ReporterDependencies = defaultReporterDependencies,
    trustedControls?: TrustedDockerControls,
  ) {
    this.invocationId = sink.invocationId;
    this.invocation = {
      id: sink.invocationId,
      github_run_id: optionalTelemetry(environment.GITHUB_RUN_ID),
      github_run_attempt: optionalTelemetry(environment.GITHUB_RUN_ATTEMPT),
    };
    this.apiProxyEnabled = config.enableApiProxy === true;
    this.expectedConfiguredMax = config.maxAiCredits ?? null;
    this.keepContainers = config.keepContainers === true;
    this.cleanupStatus = this.keepContainers ? 'skipped' : 'succeeded';
    this.sink = sink;
    this.dependencies = dependencies;
    this.trustedDockerExecutable = this.apiProxyEnabled
      ? trustedControls?.executable
        ?? dependencies.resolveDockerExecutable(config, environment)
      : null;
    this.trustedDockerHost = this.apiProxyEnabled
      ? trustedControls?.host
        ?? dependencies.resolveDockerHost(config, environment)
      : null;
    this.trustedControlDirectory = this.apiProxyEnabled
      ? trustedControls?.controlDirectory
        ?? dependencies.createControlDirectory(config, environment)
      : null;
    if (trustedControls && this.trustedControlDirectory) {
      this.exitCleanupHandler = () => {
        fs.rmSync(this.trustedControlDirectory!, { recursive: true, force: true });
      };
      process.once('exit', this.exitCleanupHandler);
    }
  }

  async captureBeforeCleanup(
    workDir: string,
    phase: GuardResultCapturePhase,
    agentExitCode: number | null = null,
  ): Promise<void> {
    if (this.capture) return;
    this.agentExitCode = agentExitCode;
    this.capturedAt = this.dependencies.now().toISOString();

    if (!this.apiProxyEnabled) {
      this.capture = { ok: false, reason: 'api_proxy_disabled' };
    } else {
      try {
        let stableSignature: string | undefined;
        for (let attempt = 0; attempt < PROXY_QUIESCENCE_ATTEMPTS; attempt++) {
          const raw = await this.dependencies.readProxyReflect(
            workDir,
            this.trustedDockerExecutable!,
          );
          const capture = parseCapture(
            raw,
            this.invocationId,
            this.expectedConfiguredMax,
            this.dependencies.now(),
          );
          this.capture = capture;
          if (capture.ok) {
            const evidence = capture.evidence;
            const signature = JSON.stringify({
              generation: evidence.requestGeneration,
              terminalEventId: evidence.lastTerminalEvent?.event_id ?? null,
              totalAiCredits: evidence.aiCredits.total,
              localGuardCount: evidence.localGuardCount,
              upstreamHttp403Count: evidence.upstreamHttp403Count,
            });
            if (signature === stableSignature) break;
            stableSignature = signature;
            if (attempt === PROXY_QUIESCENCE_ATTEMPTS - 1) {
              this.capture = { ok: false, reason: 'proxy_state_unstable' };
              break;
            }
          } else if (capture.reason !== 'proxy_requests_in_flight') {
            break;
          } else {
            stableSignature = undefined;
            if (attempt === PROXY_QUIESCENCE_ATTEMPTS - 1) break;
          }
          await new Promise(resolve => setTimeout(
            resolve,
            PROXY_QUIESCENCE_INTERVAL_MS,
          ));
        }
      } catch {
        this.capture = {
          ok: false,
          reason: phase === 'startup_failure'
            ? 'proxy_startup_failure'
            : 'proxy_reflect_unavailable',
        };
      }
    }

    if (phase === 'startup_failure') {
      const capture = this.capture;
      this.workflowFailure = capture
        && !capture.ok
        && capture.reason === 'proxy_startup_failure'
        ? 'proxy_startup_failure'
        : 'container_startup_failure';
    }
  }

  markCleanupFailed(): void {
    this.cleanupStatus = 'failed';
  }

  async verifyAfterCleanup(): Promise<void> {
    if (!this.apiProxyEnabled || this.keepContainers || !this.trustedDockerExecutable) {
      return;
    }
    const removed = await this.dependencies.verifyContainersRemoved(
      this.trustedDockerExecutable,
    );
    if (!removed) {
      this.markCleanupFailed();
      throw new Error('AWF cleanup did not remove all guarded containers');
    }
  }

  markWorkflowFailure(reason: GuardResultFailureReason = 'workflow_failure'): void {
    if (!this.workflowFailure) {
      this.workflowFailure = reason;
    }
  }

  async emitAfterCleanup(): Promise<void> {
    await this.emit();
  }

  async emitFailure(): Promise<void> {
    if (!this.capture) {
      this.markWorkflowFailure();
    }
    await this.emit();
  }

  async closeWithoutResult(): Promise<void> {
    if (this.emitted) return;
    this.emitted = true;
    this.releaseControlDirectory();
    await this.sink.closeWithoutResult();
  }

  private classify(): { classification: GuardResultClassification; reason: string } {
    if (this.workflowFailure) {
      return { classification: 'indeterminate', reason: this.workflowFailure };
    }
    if (!this.capture) {
      return { classification: 'indeterminate', reason: 'workflow_failure' };
    }
    if (!this.capture.ok) {
      return { classification: 'indeterminate', reason: this.capture.reason };
    }

    const { evidence } = this.capture;
    const terminal = evidence.lastTerminalEvent;
    if (terminal?.kind === 'local_response') {
      return {
        classification: 'indeterminate',
        reason: 'local_proxy_response',
      };
    }
    if (terminal?.kind === 'local_guard') {
      if (terminal.type !== 'ai_credits_limit_exceeded') {
        return { classification: 'indeterminate', reason: 'other_local_guard' };
      }
      if (this.agentExitCode === null || this.agentExitCode === 0) {
        return {
          classification: 'indeterminate',
          reason: 'guard_rejection_without_agent_failure',
        };
      }
      return {
        classification: 'local_guard_rejection',
        reason: 'ai_credits_limit_exceeded',
      };
    }
    if (terminal?.kind === 'upstream_response' && terminal.status_code === 403) {
      return { classification: 'upstream_http_403', reason: 'upstream_http_403' };
    }
    if (evidence.aiCredits.configuredMax === null) {
      return { classification: 'limit_not_configured', reason: 'limit_not_configured' };
    }
    if (evidence.aiCredits.total < evidence.aiCredits.effectiveMax) {
      return { classification: 'below_limit', reason: 'below_limit' };
    }
    return {
      classification: 'indeterminate',
      reason: 'threshold_reached_without_rejection',
    };
  }

  private buildRecord(): GuardResultRecord {
    const classification = this.classify();
    const evidence = this.capture?.ok ? this.capture.evidence : null;
    return {
      schema_version: GUARD_RESULT_SCHEMA_VERSION,
      result_type: 'awf_guard_result',
      ...classification,
      invocation: this.invocation,
      agent_exit_code: this.agentExitCode,
      cleanup: {
        status: this.cleanupStatus,
      },
      captured_at: this.capturedAt,
      emitted_at: this.dependencies.now().toISOString(),
      proxy: evidence ? {
        instance_id: evidence.proxy.instanceId,
        version: evidence.proxy.version,
        started_at: evidence.proxy.startedAt,
        snapshot_at: evidence.proxy.snapshotAt,
        snapshot_age_ms: evidence.proxy.snapshotAgeMs,
      } : null,
      ai_credits: evidence ? {
        total: evidence.aiCredits.total,
        configured_max: evidence.aiCredits.configuredMax,
        effective_max: evidence.aiCredits.effectiveMax,
        hard_cap: evidence.aiCredits.hardCap,
      } : null,
      terminal_event: evidence?.lastTerminalEvent ?? null,
      local_guard_rejections: evidence?.localGuardCount ?? null,
      upstream_http_403: evidence ? {
        count: evidence.upstreamHttp403Count,
        last: evidence.lastUpstreamHttp403,
      } : null,
    };
  }

  private async emit(): Promise<void> {
    if (this.emitted) return;
    this.emitted = true;
    this.releaseControlDirectory();
    await this.sink.emit(this.buildRecord());
  }

  private releaseControlDirectory(): void {
    if (this.exitCleanupHandler) {
      process.removeListener('exit', this.exitCleanupHandler);
      this.exitCleanupHandler = undefined;
    }
    if (this.trustedControlDirectory) {
      fs.rmSync(this.trustedControlDirectory, { recursive: true, force: true });
    }
  }
}

async function createGuardResultReporterWithDependencies(
  config: WrapperConfig,
  sink: GuardResultSink,
  environment: NodeJS.ProcessEnv,
  dependencies: ReporterFactoryDependencies,
): Promise<GuardResultReporter> {
  if (!config.enableApiProxy) {
    return new GuardResultReporter(
      config,
      sink,
      environment,
      dependencies.reporter,
    );
  }
  const executable = dependencies.reporter.resolveDockerExecutable(config, environment);
  const host = dependencies.reporter.resolveDockerHost(config, environment);
  const controlDirectory = dependencies.reporter.createControlDirectory(config, environment);
  try {
    await dependencies.removeStaleAgentContainers(
      executable,
      dependencies.buildTrustedDockerEnvironment(executable, host, controlDirectory),
    );
    dependencies.assertGuardResultTrustBoundary(config, environment);
    const verifiedExecutable =
      dependencies.reporter.resolveDockerExecutable(config, environment);
    const verifiedHost = dependencies.reporter.resolveDockerHost(config, environment);
    if (verifiedExecutable !== executable || verifiedHost !== host) {
      throw new Error(
        'Invalid AWF guard-result configuration: Docker controls changed during stale-agent removal',
      );
    }
    return new GuardResultReporter(
      config,
      sink,
      environment,
      dependencies.reporter,
      {
        executable: verifiedExecutable,
        host: verifiedHost,
        controlDirectory,
      },
    );
  } catch (error) {
    dependencies.removeControlDirectory(controlDirectory);
    throw error;
  }
}

const defaultReporterFactoryDependencies: ReporterFactoryDependencies = {
  reporter: defaultReporterDependencies,
  removeStaleAgentContainers,
  buildTrustedDockerEnvironment,
  assertGuardResultTrustBoundary,
  removeControlDirectory: (controlDirectory) => {
    fs.rmSync(controlDirectory, { recursive: true, force: true });
  },
};

export async function createGuardResultReporter(
  config: WrapperConfig,
  sink: GuardResultSink,
  environment: NodeJS.ProcessEnv = process.env,
): Promise<GuardResultReporter> {
  return createGuardResultReporterWithDependencies(
    config,
    sink,
    environment,
    defaultReporterFactoryDependencies,
  );
}

/** @internal Exposed only for focused lifecycle tests. */
// ts-prune-ignore-next
export const guardResultTestHelpers = {
  createGuardResultReporterWithDependencies,
  removeStaleAgentContainers,
  verifyAwfContainersRemoved,
};
