import { GUARDED_PIPE_BUF_BYTES } from './guard-result-pipe-write';
import { GuardResultWriterBuffer } from './guard-result-writer';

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
