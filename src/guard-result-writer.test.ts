import { EventEmitter } from 'events';
import { GUARDED_PIPE_BUF_BYTES } from './guard-result-pipe-write';
import {
  GuardResultWriterBuffer,
  runGuardResultWriter,
} from './guard-result-writer';

function record(): Buffer {
  return Buffer.from(
    '{"schema_version":1,"result_type":"awf_guard_result"}\n',
    'utf8',
  );
}

describe('GuardResultWriterBuffer', () => {
  it('assembles partial control-pipe reads into one record', () => {
    const input = record();
    const buffer = new GuardResultWriterBuffer();

    buffer.append(input.subarray(0, 7));
    buffer.append(input.subarray(7, 31));
    buffer.append(input.subarray(31));

    expect(buffer.finish()).toEqual(input);
  });

  describe('runGuardResultWriter', () => {
    function harness() {
      const stdin = new EventEmitter();
      const stdout = { write: jest.fn() };
      const stderr = { write: jest.fn() };
      const closeSync = jest.fn();
      const writeRecord = jest.fn();
      const exit = jest.fn((code: number): never => {
        throw new Error(`exit:${code}`);
      });
      const dependencies = {
        stdin,
        stdout,
        stderr,
        closeSync,
        writeRecord,
        exit,
      };
      return {
        stdin,
        stdout,
        stderr,
        closeSync,
        writeRecord,
        exit,
        dependencies,
      };
    }

    it('writes readiness then one validated record', () => {
      const test = harness();
      runGuardResultWriter(test.dependencies);

      expect(test.stdout.write).toHaveBeenCalledWith('ready\n');
      test.stdin.emit('data', record().subarray(0, 9));
      test.stdin.emit('data', record().subarray(9));
      test.stdin.emit('end');
      test.stdin.emit('end');

      expect(test.writeRecord).toHaveBeenCalledTimes(1);
      expect(test.writeRecord).toHaveBeenCalledWith(3, record());
      expect(test.closeSync).toHaveBeenCalledWith(3);
      expect(test.stdout.write).toHaveBeenLastCalledWith('ok\n');
      expect(test.exit).not.toHaveBeenCalled();
    });

    it('closes without a record on clean control EOF', () => {
      const test = harness();
      runGuardResultWriter(test.dependencies);

      expect(() => test.stdin.emit('end')).toThrow('exit:0');
      expect(test.closeSync).toHaveBeenCalledWith(3);
      expect(test.writeRecord).not.toHaveBeenCalled();
    });

    it('fails on invalid and oversized control input', () => {
      const malformed = harness();
      runGuardResultWriter(malformed.dependencies);
      malformed.stdin.emit('data', Buffer.from('{broken}\n'));
      expect(() => malformed.stdin.emit('end')).toThrow('exit:74');
      expect(malformed.stderr.write).toHaveBeenCalledWith(
        expect.stringContaining('record is not valid JSON'),
      );

      const oversized = harness();
      runGuardResultWriter(oversized.dependencies);
      expect(() => oversized.stdin.emit(
        'data',
        Buffer.alloc(GUARDED_PIPE_BUF_BYTES + 1),
      )).toThrow('exit:74');
    });

    it('fails on control-pipe and atomic-write errors', () => {
      const controlError = harness();
      runGuardResultWriter(controlError.dependencies);
      expect(() => controlError.stdin.emit('error', new Error('closed')))
        .toThrow('exit:74');
      expect(controlError.stderr.write).toHaveBeenCalledWith(
        expect.stringContaining('control pipe read failed'),
      );

      const writeError = harness();
      writeError.writeRecord.mockImplementation(() => {
        throw new Error('EPIPE');
      });
      runGuardResultWriter(writeError.dependencies);
      writeError.stdin.emit('data', record());
      expect(() => writeError.stdin.emit('end')).toThrow('exit:74');
      expect(writeError.stderr.write).toHaveBeenCalledWith(
        expect.stringContaining('atomic pipe write failed'),
      );
    });
  });

  it('accepts EOF without a record for pre-run configuration failure', () => {
    expect(new GuardResultWriterBuffer().finish()).toBeNull();
  });

  it.each([
    ['corrupt JSON', Buffer.from('{broken}\n')],
    ['missing newline', Buffer.from('{}')],
    ['multiple records', Buffer.from(`${record().toString()}${record().toString()}`)],
    ['wrong schema', Buffer.from('{"schema_version":2,"result_type":"awf_guard_result"}\n')],
    ['wrong type', Buffer.from('{"schema_version":1,"result_type":"attacker"}\n')],
  ])('rejects %s', (_name, input) => {
    const buffer = new GuardResultWriterBuffer();
    buffer.append(input);
    expect(() => buffer.finish()).toThrow();
  });

  it('rejects oversized input before serialization', () => {
    const buffer = new GuardResultWriterBuffer();
    expect(() => buffer.append(Buffer.alloc(GUARDED_PIPE_BUF_BYTES + 1)))
      .toThrow('record exceeds PIPE_BUF bound');
  });
});
