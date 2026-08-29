#!/usr/bin/env node

import { program } from './cli-options';
import { createMainAction } from './commands/main-action';
import { registerSubcommands } from './commands/subcommands';
import {
  INTERNAL_GUARD_RESULT_WRITER_ARG,
  runGuardResultWriter,
} from './guard-result-writer';

program.action(createMainAction(program.getOptionValueSource.bind(program)));
registerSubcommands(program);

// Only parse arguments if this file is run directly (not imported as a module)
if (require.main === module) {
  if (process.argv[2] === INTERNAL_GUARD_RESULT_WRITER_ARG) {
    runGuardResultWriter();
  } else {
    program.parse();
  }
}
