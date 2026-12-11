## What this changes

## Safety checklist
- [ ] Anything that changes a server is off by default and reversible
- [ ] `-dry-run` shows the change without making it
- [ ] Works with `require_pq = yes`
- [ ] `make test` passes; new behaviour has a test
- [ ] For mitigation rules: source linked, side effects described, apply and revert tested
