import * as fs from 'fs';
import {
  GUARDED_PIPE_BUF_BYTES,
  writeGuardResultRecord,
} from './guard-result-pipe-write';

const OUTPUT_FD = 3;
export const INTERNAL_GUARD_RESULT_WRITER_ARG = '__awf_internal_guard_result_writer_v1';

interface GuardResultWriterDependencies {
  stdin: {
    on(event: 'data', listener: (chunk: Buffer) => void): unknown;
    on(event: 'end', listener: () => void): unknown;
    on(event: 'error', listener: (error: Error) => void): unknown;
  };
  stdout: { write: (message: string) => unknown };
  stderr: { write: (message: string) => unknown };
  closeSync: (fd: number) => void;
  writeRecord: (fd: number, record: Buffer) => void;
  exit: (code: number) => never;
}

const defaultWriterDependencies: GuardResultWriterDependencies = {
  stdin: process.stdin,
  stdout: process.stdout,
  stderr: process.stderr,
  closeSync: fs.closeSync,
  writeRecord: writeGuardResultRecord,
  exit: process.exit,
};

export class GuardResultWriterBuffer {
  private input = Buffer.alloc(0);

  append(chunk: Buffer): void {
    this.input = Buffer.concat([this.input, chunk]);
    if (this.input.length > GUARDED_PIPE_BUF_BYTES) {
      throw new Error('record exceeds PIPE_BUF bound');
    }
  }

  finish(): Buffer | null {
    if (this.input.length === 0) {
      return null;
    }
    const newlineIndex = this.input.indexOf(0x0a);
    if (newlineIndex !== this.input.length - 1
      || this.input.indexOf(0x0a, newlineIndex + 1) !== -1) {
      throw new Error('expected exactly one newline-terminated record');
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(this.input.subarray(0, -1).toString('utf8'));
    } catch {
      throw new Error('record is not valid JSON');
    }
    if (parsed === null
      || typeof parsed !== 'object'
      || Array.isArray(parsed)
      || !('schema_version' in parsed)
      || parsed.schema_version !== 1
      || !('result_type' in parsed)
      || parsed.result_type !== 'awf_guard_result') {
      throw new Error('record does not match the guard-result envelope');
    }
    return this.input;
  }
}

export function runGuardResultWriter(
  dependencies: GuardResultWriterDependencies = defaultWriterDependencies,
): void {
  const buffer = new GuardResultWriterBuffer();
  let finished = false;

  function fail(message: string): never {
    dependencies.stderr.write(`AWF guard-result writer: ${message}\n`);
    return dependencies.exit(74);
  }

  function finish(): void {
    if (finished) return;
    finished = true;

    let record: Buffer | null;
    try {
      record = buffer.finish();
    } catch (error) {
      fail(error instanceof Error ? error.message : 'invalid record');
    }
    if (record === null) {
      dependencies.closeSync(OUTPUT_FD);
      dependencies.exit(0);
    }

    try {
      dependencies.writeRecord(OUTPUT_FD, record);
    } catch {
      fail('atomic pipe write failed');
    }

    dependencies.closeSync(OUTPUT_FD);
    dependencies.stdout.write('ok\n');
  }

  dependencies.stdin.on('data', (chunk: Buffer) => {
    try {
      buffer.append(chunk);
    } catch (error) {
      fail(error instanceof Error ? error.message : 'invalid record');
    }
  });
  dependencies.stdin.on('end', finish);
  dependencies.stdin.on('error', () => fail('control pipe read failed'));
  dependencies.stdout.write('ready\n');
}
