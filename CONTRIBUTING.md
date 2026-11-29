# Contributing to clawleak

Contributions for new AI coding agent stores, high-precision secret rules, and false-positive reductions are very welcome.

## Development Setup

```bash
npm install
npm run lint
npm run typecheck
npm run test:run
```

## Rules for Submitting Secret Detectors or Tests

1. **Synthetic Fixtures Only:** Never paste real credentials in issues, PRs, or tests. Assemble synthetic test strings dynamically in `tests/*.test.ts`.
2. **Low False Positives:** Every new rule in `src/rules.ts` should include negative placeholder/template coverage in `tests/rules.test.ts`.
3. **Isolated Sandboxes:** All tests must use temporary `os.tmpdir()` directories (`cwd` / `homeDir`) and never touch the developer's home directory.
