# Helping out

The best contribution is a hole that Hullcheck misses, or a false alarm. Open an issue with the smallest piece of code that shows it.

To add or change a rule:

1. Describe it in `src/catalog.js`. Write for someone who has never heard of the problem.
2. Add the check in `src/rules/`. Anything that follows visitor input belongs in `src/flow.js`.
3. Add two examples to `test/cases.js`: code that must be reported and a safe version that must stay quiet. The tests fail when a rule has no example.
4. Run `npm install` and `npm test`.

A rule that is often wrong is worse than no rule, because people stop reading. If a check cannot be sure, report it with `confidence: 'possible'`.
