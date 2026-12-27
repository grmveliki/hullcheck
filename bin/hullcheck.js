#!/usr/bin/env node
import { main } from '../src/cli.js';

// Exit codes: 0 = fine, 1 = problems found, 2 = the check itself failed
main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (error) => {
  console.error(`Hullcheck could not finish: ${error.message}`);
  if (process.env.DEBUG) console.error(error.stack);
  process.exitCode = 2;
});
