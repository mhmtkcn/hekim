# Contributing

Thanks for helping. Hekim runs as root on other people's servers, so the
bar for changes is "safe first, clever second".

## Mitigation rules (the most useful thing you can send)

When a bug is exploited in the wild and distributions have no fix yet, a
good mitigation rule helps everyone who runs Hekim. Rules live in
[`packaging/mitigations.d.example`](packaging/mitigations.d.example); each
one is an example that people read, test and copy themselves. Hekim never
downloads rules.

A rule pull request needs:

1. **A source for the mitigation.** The vendor's advisory, the
   distribution's security tracker, or CISA. Link it in the rule's comments.
   No rule based on a guess or a blog post alone.
2. **The side effects, in plain words.** What stops working while the rule
   is in place.
3. **The mildest action that works.** Prefer `config` over `limit`, `limit`
   over `stop`, and `stop` over `command`.
4. **`only_if_exposed`** wherever the risk is network-facing.
5. **How you tested it,** including the revert: `hekim mitigate apply` and
   `hekim mitigate revert` on a real system, and which distribution and
   version.

Rules that try to stop SSH, databases, DNS, routing or web servers, or to
firewall port 22, are refused by Hekim itself and won't be merged.

## Code

- Go standard library only; no new dependencies.
- `make test` must pass, and new behaviour needs a test.
- Anything that changes a server must be off by default, reversible, and
  covered by `-dry-run`.
- Anything that talks to the network must work with `require_pq = yes`.

## Security problems

Please don't open a public issue. See [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is licensed under the
BSD 3-Clause License, and that it is provided as is, without warranty
(see [DISCLAIMER.md](DISCLAIMER.md)).
