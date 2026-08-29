import execa = require('execa');
import * as path from 'path';

type ExecaReturnValue = execa.ExecaReturnValue<string>;

const GUARD_RESULT_PIPE_LAUNCHER = `
import os
import signal
import subprocess
import sys
import time

close_reader = sys.argv[1] == "1"
read_fd, write_fd = os.pipe()
environment = os.environ.copy()
environment["AWF_GUARD_RESULT_FD"] = str(write_fd)
forwarded_signals = {signal.SIGINT, signal.SIGTERM}
signal.pthread_sigmask(signal.SIG_BLOCK, forwarded_signals)
reader_open = True
if close_reader:
    os.close(read_fd)
    reader_open = False
child = subprocess.Popen(
    sys.argv[2:],
    env=environment,
    pass_fds=(write_fd,),
    stdin=subprocess.DEVNULL,
    stdout=sys.stderr,
    start_new_session=True,
)
os.close(write_fd)

class TerminationRequested(Exception):
    pass

def request_termination(signum, _frame):
    raise TerminationRequested(signum)

def terminate_and_reap(signum):
    try:
        os.killpg(child.pid, signum)
    except ProcessLookupError:
        pass

    deadline = time.monotonic() + 3.5
    while time.monotonic() < deadline:
        child.poll()
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        child.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()

signal.signal(signal.SIGTERM, request_termination)
signal.signal(signal.SIGINT, request_termination)
try:
    signal.pthread_sigmask(signal.SIG_UNBLOCK, forwarded_signals)

    if reader_open:
        while True:
            chunk = os.read(read_fd, 4096)
            if not chunk:
                break
            offset = 0
            while offset < len(chunk):
                written = os.write(1, chunk[offset:])
                if written == 0:
                    raise BrokenPipeError("guard-result forwarding write was partial")
                offset += written
        os.close(read_fd)
        reader_open = False

    status = child.wait()
except TerminationRequested as termination:
    signal.pthread_sigmask(signal.SIG_BLOCK, forwarded_signals)
    if reader_open:
        os.close(read_fd)
    terminate_and_reap(termination.args[0])
    os._exit(128 + termination.args[0])
except BaseException:
    signal.pthread_sigmask(signal.SIG_BLOCK, forwarded_signals)
    if reader_open:
        os.close(read_fd)
    terminate_and_reap(signal.SIGTERM)
    raise

sys.exit(status if status >= 0 else 128 - status)
`.trim();

export interface AwfOptions {
  allowDomains?: string[];
  blockDomains?: string[];
  keepContainers?: boolean;
  logLevel?: 'debug' | 'info' | 'warn' | 'error';
  buildLocal?: boolean;
  imageRegistry?: string;
  imageTag?: string;
  timeout?: number; // milliseconds
  env?: Record<string, string>;
  configFile?: string;
  volumeMounts?: string[]; // Volume mounts in format: host_path:container_path[:mode]
  containerWorkDir?: string; // Working directory inside the container
  tty?: boolean; // Allocate pseudo-TTY (required for interactive tools like Claude Code)
  dnsServers?: string[]; // DNS servers to use (e.g., ['8.8.8.8', '2001:4860:4860::8888'])
  allowHostPorts?: string; // Ports or port ranges to allow for host access (e.g., '3000' or '3000-8000')
  allowHostServicePorts?: string; // Ports to allow ONLY to host gateway (bypasses dangerous port restrictions)
  enableApiProxy?: boolean; // Enable API proxy sidecar for LLM credential management
  difcProxyHost?: string; // Connect to external DIFC proxy at host:port (enables CLI proxy)
  difcProxyCaCert?: string; // Path to TLS CA cert written by the external DIFC proxy
  rateLimitRpm?: number; // Requests per minute per provider
  rateLimitRph?: number; // Requests per hour per provider
  rateLimitBytesPm?: number; // Request bytes per minute per provider
  noRateLimit?: boolean; // Disable rate limiting
  envAll?: boolean; // Pass all host environment variables to container (--env-all)
  cliEnv?: Record<string, string>; // Explicit -e KEY=VALUE flags passed to AWF CLI
  skipPull?: boolean; // Use local images without pulling from registry (--skip-pull)
  copilotApiTarget?: string; // Custom Copilot API target (--copilot-api-target)
  openaiApiTarget?: string; // Custom OpenAI API target (--openai-api-target)
  anthropicApiTarget?: string; // Custom Anthropic API target (--anthropic-api-target)
  captureGuardResult?: boolean; // Capture the result through an inherited anonymous pipe
  closeGuardResultReader?: boolean; // Close the anonymous-pipe reader before AWF emits
  proxyLogsDir?: string; // Host path used for Squid and API-proxy logs
  topologyAttach?: string[]; // Trusted external containers to attach to awf-net
}

export interface AwfResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  success: boolean;
  timedOut: boolean;
  workDir?: string; // Extracted from stderr logs
  guardResult?: string; // Raw newline-delimited guard-result channel output
}

/**
 * Helper class for running awf commands in tests
 */
export class AwfRunner {
  private awfPath: string;

  constructor(awfPath?: string) {
    // Default to the built CLI in dist/cli.js
    this.awfPath = awfPath || path.resolve(__dirname, '../../dist/cli.js');
  }

  /**
   * Run an awf command
   */
  async run(command: string, options: AwfOptions = {}): Promise<AwfResult> {
    const args: string[] = [];

    if (options.configFile) {
      args.push('--config', options.configFile);
    }

    // Add allow-domains
    if (options.allowDomains && options.allowDomains.length > 0) {
      args.push('--allow-domains', options.allowDomains.join(','));
    }

    // Add block-domains
    if (options.blockDomains && options.blockDomains.length > 0) {
      args.push('--block-domains', options.blockDomains.join(','));
    }

    // Add other flags
    if (options.keepContainers) {
      args.push('--keep-containers');
    }

    if (options.logLevel) {
      args.push('--log-level', options.logLevel);
    }

    if (options.buildLocal) {
      args.push('--build-local');
    }

    if (options.skipPull) {
      args.push('--skip-pull');
    }

    if (options.imageRegistry) {
      args.push('--image-registry', options.imageRegistry);
    }

    if (options.imageTag) {
      args.push('--image-tag', options.imageTag);
    }
    if (options.proxyLogsDir) {
      args.push('--proxy-logs-dir', options.proxyLogsDir);
    }
    for (const containerName of options.topologyAttach ?? []) {
      args.push('--topology-attach', containerName);
    }

    // Add volume mounts
    if (options.volumeMounts && options.volumeMounts.length > 0) {
      options.volumeMounts.forEach(mount => {
        args.push('--mount', mount);
      });
    }

    // Add container working directory
    if (options.containerWorkDir) {
      args.push('--container-workdir', options.containerWorkDir);
    }

    // Add TTY flag
    if (options.tty) {
      args.push('--tty');
    }

    // Add DNS servers
    if (options.dnsServers && options.dnsServers.length > 0) {
      args.push('--dns-servers', options.dnsServers.join(','));
    }

    // Add allow-host-ports
    if (options.allowHostPorts) {
      args.push('--allow-host-ports', options.allowHostPorts);
    }

    // Add allow-host-service-ports
    if (options.allowHostServicePorts) {
      args.push('--allow-host-service-ports', options.allowHostServicePorts);
    }

    // Add enable-api-proxy flag
    if (options.enableApiProxy) {
      args.push('--enable-api-proxy');
    }

    // Add DIFC proxy flags (replaces --enable-cli-proxy)
    if (options.difcProxyHost) {
      args.push('--difc-proxy-host', options.difcProxyHost);
    }
    if (options.difcProxyCaCert) {
      args.push('--difc-proxy-ca-cert', options.difcProxyCaCert);
    }

    // Add API target flags
    if (options.copilotApiTarget) {
      args.push('--copilot-api-target', options.copilotApiTarget);
    }
    if (options.openaiApiTarget) {
      args.push('--openai-api-target', options.openaiApiTarget);
    }
    if (options.anthropicApiTarget) {
      args.push('--anthropic-api-target', options.anthropicApiTarget);
    }

    // Add rate limit flags
    if (options.rateLimitRpm !== undefined) {
      args.push('--rate-limit-rpm', String(options.rateLimitRpm));
    }
    if (options.rateLimitRph !== undefined) {
      args.push('--rate-limit-rph', String(options.rateLimitRph));
    }
    if (options.rateLimitBytesPm !== undefined) {
      args.push('--rate-limit-bytes-pm', String(options.rateLimitBytesPm));
    }
    if (options.noRateLimit) {
      args.push('--no-rate-limit');
    }
    // Add --env-all flag
    if (options.envAll) {
      args.push('--env-all');
    }

    // Add explicit -e KEY=VALUE flags
    if (options.cliEnv) {
      for (const [key, value] of Object.entries(options.cliEnv)) {
        args.push('-e', `${key}=${value}`);
      }
    }

    // Add -- separator before command
    args.push('--');

    // Add the command to execute
    args.push(command);

    const execOptions: execa.Options = {
      reject: false, // Don't throw on non-zero exit
      all: true,
      timeout: options.timeout || 120000, // Default 2 minutes
      env: {
        ...process.env,
        ...options.env,
      },
      ...(options.captureGuardResult ? { stripFinalNewline: false } : {}),
    };

    let result: ExecaReturnValue;
    let guardResult: string | undefined;

    try {
      if (options.captureGuardResult || options.closeGuardResultReader) {
        result = await execa('/usr/bin/python3', [
          '-c',
          GUARD_RESULT_PIPE_LAUNCHER,
          options.closeGuardResultReader ? '1' : '0',
          process.execPath,
          this.awfPath,
          ...args,
        ], {
          ...execOptions,
        });
        guardResult = options.captureGuardResult ? result.stdout || '' : undefined;
      } else {
        result = await execa(process.execPath, [this.awfPath, ...args], execOptions);
      }
    } catch (error: any) {
      // Handle timeout
      if (error.timedOut) {
        return {
          exitCode: -1,
          stdout: error.stdout || '',
          stderr: error.stderr || '',
          success: false,
          timedOut: true,
          guardResult,
        };
      }
      throw error;
    }

    // With reject: false, execa returns instead of throwing on timeout.
    // Detect this case and return a proper timeout result.
    if (result.timedOut) {
      return {
        exitCode: -1,
        stdout: result.stdout || '',
        stderr: result.stderr || '',
        success: false,
        timedOut: true,
        workDir: this.extractWorkDir(result.stderr || ''),
        guardResult,
      };
    }

    // Extract work directory from stderr logs
    const workDir = this.extractWorkDir(result.stderr || '');

    // Normalize exit code to handle undefined (defaults to 0)
    const exitCode = result.exitCode ?? 0;

    return {
      exitCode,
      stdout: result.stdout || '',
      stderr: result.stderr || '',
      success: exitCode === 0,
      timedOut: false,
      workDir,
      guardResult,
    };
  }

  /**
   * Run awf with sudo in compat mode (legacy iptables-based enforcement).
   *
   * Prefer `run()` for new tests — it uses the default strict security mode
   * (network-isolation, no sudo required).
   *
   * @param command - Command to execute:
   *   - String: Complete shell command (may contain $vars, pipes, redirects)
   *            Passed as single argument to preserve shell syntax
   *   - Array: Pre-parsed argv array, each element will be shell-escaped
   *
   * IMPORTANT: When passing strings with shell variables like $HOME or $(pwd),
   * use the string format to ensure they expand in the container, not on host.
   *
   * Examples:
   *   runWithSudo('echo $HOME && pwd')  // Variables expand in container ✅
   *   runWithSudo(['echo', '$HOME'])    // Literal string "$HOME" ❌
   */
  async runWithSudo(command: string, options: AwfOptions = {}): Promise<AwfResult> {
    const args: string[] = [];

    // Preserve environment variables using both -E and --preserve-env for critical vars
    // This is needed because sudo's env_reset may strip vars even with -E
    args.push('-E');

    // Explicitly preserve PATH and tool-specific environment variables
    // These are needed for chroot mode to find binaries on GitHub Actions runners
    const criticalEnvVars = [
      'PATH',
      'HOME',
      'USER',
      'GOROOT',
      'CARGO_HOME',
      'JAVA_HOME',
      'DOTNET_ROOT',
    ].filter(v => process.env[v]);

    if (criticalEnvVars.length > 0) {
      args.push('--preserve-env=' + criticalEnvVars.join(','));
    }

    // Add awf path
    args.push('node', this.awfPath);

    if (options.configFile) {
      args.push('--config', options.configFile);
    }

    // runWithSudo uses the legacy iptables path
    args.push('--legacy-security');

    // Add allow-domains
    if (options.allowDomains && options.allowDomains.length > 0) {
      args.push('--allow-domains', options.allowDomains.join(','));
    }

    // Add block-domains
    if (options.blockDomains && options.blockDomains.length > 0) {
      args.push('--block-domains', options.blockDomains.join(','));
    }

    // Add other flags
    if (options.keepContainers) {
      args.push('--keep-containers');
    }

    if (options.logLevel) {
      args.push('--log-level', options.logLevel);
    }

    if (options.buildLocal) {
      args.push('--build-local');
    }

    if (options.skipPull) {
      args.push('--skip-pull');
    }

    if (options.imageRegistry) {
      args.push('--image-registry', options.imageRegistry);
    }

    if (options.imageTag) {
      args.push('--image-tag', options.imageTag);
    }

    // Add volume mounts
    if (options.volumeMounts && options.volumeMounts.length > 0) {
      options.volumeMounts.forEach(mount => {
        args.push('--mount', mount);
      });
    }

    // Add container working directory
    if (options.containerWorkDir) {
      args.push('--container-workdir', options.containerWorkDir);
    }

    // Add TTY flag
    if (options.tty) {
      args.push('--tty');
    }

    // Add DNS servers
    if (options.dnsServers && options.dnsServers.length > 0) {
      args.push('--dns-servers', options.dnsServers.join(','));
    }

    // Add allow-host-ports
    if (options.allowHostPorts) {
      args.push('--allow-host-ports', options.allowHostPorts);
    }

    // Add allow-host-service-ports
    if (options.allowHostServicePorts) {
      args.push('--allow-host-service-ports', options.allowHostServicePorts);
    }

    // Add enable-api-proxy flag
    if (options.enableApiProxy) {
      args.push('--enable-api-proxy');
    }

    // Add DIFC proxy flags (replaces --enable-cli-proxy)
    if (options.difcProxyHost) {
      args.push('--difc-proxy-host', options.difcProxyHost);
    }
    if (options.difcProxyCaCert) {
      args.push('--difc-proxy-ca-cert', options.difcProxyCaCert);
    }

    // Add API target flags
    if (options.copilotApiTarget) {
      args.push('--copilot-api-target', options.copilotApiTarget);
    }
    if (options.openaiApiTarget) {
      args.push('--openai-api-target', options.openaiApiTarget);
    }
    if (options.anthropicApiTarget) {
      args.push('--anthropic-api-target', options.anthropicApiTarget);
    }

    // Add rate limit flags
    if (options.rateLimitRpm !== undefined) {
      args.push('--rate-limit-rpm', String(options.rateLimitRpm));
    }
    if (options.rateLimitRph !== undefined) {
      args.push('--rate-limit-rph', String(options.rateLimitRph));
    }
    if (options.rateLimitBytesPm !== undefined) {
      args.push('--rate-limit-bytes-pm', String(options.rateLimitBytesPm));
    }
    if (options.noRateLimit) {
      args.push('--no-rate-limit');
    }

    // Add --env-all flag
    if (options.envAll) {
      args.push('--env-all');
    }

    // Add explicit -e KEY=VALUE flags
    if (options.cliEnv) {
      for (const [key, value] of Object.entries(options.cliEnv)) {
        args.push('-e', `${key}=${value}`);
      }
    }

    // Add -- separator before command
    args.push('--');

    // Add the command to execute
    args.push(command);

    const execOptions = {
      reject: false,
      all: true,
      timeout: options.timeout || 120000,
      env: {
        ...process.env,
        ...options.env,
      },
    };

    let result: ExecaReturnValue;

    try {
      result = await execa('sudo', args, execOptions);
    } catch (error: any) {
      if (error.timedOut) {
        return {
          exitCode: -1,
          stdout: error.stdout || '',
          stderr: error.stderr || '',
          success: false,
          timedOut: true,
        };
      }
      throw error;
    }

    // With reject: false, execa returns instead of throwing on timeout.
    // Detect this case and return a proper timeout result.
    if (result.timedOut) {
      return {
        exitCode: -1,
        stdout: result.stdout || '',
        stderr: result.stderr || '',
        success: false,
        timedOut: true,
        workDir: this.extractWorkDir(result.stderr || ''),
      };
    }

    const workDir = this.extractWorkDir(result.stderr || '');

    // Normalize exit code to handle undefined (defaults to 0)
    const exitCode = result.exitCode ?? 0;

    return {
      exitCode,
      stdout: result.stdout || '',
      stderr: result.stderr || '',
      success: exitCode === 0,
      timedOut: false,
      workDir,
    };
  }

  /**
   * Extract work directory from awf stderr logs
   * Looks for patterns like "[INFO] Using work directory: /tmp/awf-1234567890"
   */
  private extractWorkDir(stderr: string): string | undefined {
    const match = stderr.match(/Using work directory: (\/tmp\/awf-\d+)/);
    return match ? match[1] : undefined;
  }
}

/**
 * Convenience function for creating an AwfRunner
 */
export function createRunner(awfPath?: string): AwfRunner {
  return new AwfRunner(awfPath);
}
