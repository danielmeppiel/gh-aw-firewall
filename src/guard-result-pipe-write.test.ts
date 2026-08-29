import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  GUARDED_PIPE_BUF_BYTES,
  writeGuardResultRecord,
} from './guard-result-pipe-write';

describe('writeGuardResultRecord', () => {
  it('uses exactly one bounded synchronous write', () => {
    const payload = Buffer.from('{"schema_version":1}\n');
    const writeSync = jest.fn((_fd: number, record: Uint8Array) => record.length);

    writeGuardResultRecord(3, payload, writeSync);

    expect(writeSync).toHaveBeenCalledTimes(1);
    expect(writeSync).toHaveBeenCalledWith(3, payload);
  });

  it('uses the Node synchronous write primitive by default', () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'awf-pipe-write-'));
    const outputPath = path.join(directory, 'record');
    const fd = fs.openSync(outputPath, 'w');
    const payload = Buffer.from('{"schema_version":1}\n');

    try {
      writeGuardResultRecord(fd, payload);
      fs.closeSync(fd);
      expect(fs.readFileSync(outputPath)).toEqual(payload);
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // The successful path already closed the descriptor.
      }
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it('detects a partial write', () => {
    const payload = Buffer.from('{"schema_version":1}\n');
    expect(() => writeGuardResultRecord(3, payload, () => payload.length - 1))
      .toThrow('guard-result pipe write was partial');
  });

  it('propagates EPIPE from the runtime primitive', () => {
    const error = Object.assign(new Error('broken pipe'), { code: 'EPIPE' });
    expect(() => writeGuardResultRecord(3, Buffer.from('{}\n'), () => {
      throw error;
    })).toThrow(error);
  });

  it('rejects records larger than Linux PIPE_BUF', () => {
    const oversized = Buffer.alloc(GUARDED_PIPE_BUF_BYTES + 1, 0x61);
    expect(() => writeGuardResultRecord(3, oversized, jest.fn()))
      .toThrow('outside the atomic pipe bound');
  });
});
