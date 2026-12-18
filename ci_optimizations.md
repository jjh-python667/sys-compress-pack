# Layer 4 CI Optimization Proposals (Ready-to-Apply Diffs)

Kept outside git working trees so active/dirty branches are never disturbed.

## 1. `dealhunter/.github/workflows/check.yml` (-50% to -75% redundant runner minutes)
**Problems found:**
- `on: [push, pull_request]` fires duplicate runs on every PR branch push (4 matrix jobs per commit!).
- Missing `concurrency` (`cancel-in-progress: true`) wastes runners on superseded commits.
- Missing `paths-ignore` runs full Ubuntu+Windows matrices on pure `*.md` / doc edits.

**Compressed workflow:**
```yaml
name: Check Deal Hunter

on:
  push:
    branches: [main]
    paths-ignore: ['**/*.md', 'docs/**']
  pull_request:
    paths-ignore: ['**/*.md', 'docs/**']

concurrency:
  group: check-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  check:
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      fail-fast: true
      matrix:
        os: [ubuntu-latest, windows-latest]
    env:
      WRANGLER_SEND_METRICS: 'false'
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '24'
          cache: npm
      - run: npm ci
      - run: npm run typecheck && npm test && npm run build:check
```

## 2. `jjh-python667.github.io/.github/workflows/site-patrol.yml`
**Problems found:**
- `pull_request` triggers `self-check` even for pure README/markdown edits.
- Pinning patch Node `22.23.4` causes cache misses when GitHub runner image updates; use `'22'`.

**Targeted patch:** Add `paths` under `pull_request:` (`['scripts/**', 'docs/**', 'src/**', 'package.json', '.github/workflows/site-patrol.yml']`) and change `node-version: '22.23.4'` -> `'22'`.

## 3. `personal-learning-agent/.github/workflows/tests.yml`
**Problems found:**
- `on: [push, pull_request]` without `branches: [main]` or `concurrency` causes duplicate runs.
- `setup-python@v5` missing `cache: 'pip'`, re-downloading wheels every run.

**Targeted patch:** Restrict `push` to `branches: [main]`, add `concurrency` (`cancel-in-progress: true`), and add `cache: 'pip'` to `actions/setup-python@v5`.
