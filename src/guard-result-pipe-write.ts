import * as fs from 'fs';

export const GUARDED_PIPE_BUF_BYTES = 4096;

type WriteSync = (fd: number, buffer: Uint8Array) => number;

/**
 * Perform the sole write to the caller-owned anonymous pipe. Linux guarantees
 * that one write no larger than PIPE_BUF is not interleaved with other writers.
 */
export function writeGuardResultRecord(
  fd: number,
  record: Buffer,
  writeSync: WriteSync = (targetFd, buffer) => fs.writeSync(targetFd, buffer),
): void {
  if (record.length === 0 || record.length > GUARDED_PIPE_BUF_BYTES) {
    throw new Error('guard-result record is outside the atomic pipe bound');
  }
  const written = writeSync(fd, record);
  if (written !== record.length) {
    throw new Error('guard-result pipe write was partial');
  }
}
