# Reporting a security issue

**English** · [日本語](SECURITY.ja.md)

Use [GitHub's private vulnerability reporting form](https://github.com/penguin425/nagiori/security/advisories/new) to report a suspected vulnerability. Keep details and reproduction steps out of public issues and pull requests until a fix is available.

## What to include

- The output of `nagiori --version` or the commit ID, your operating system, and the `--pq` option used at enrollment. Mention if you omitted it.
- The affected feature, conditions, required privileges, and whether the connection was direct or relayed.
- The expected behavior, actual behavior, and impact. If you can reproduce the issue safely, include the smallest set of steps that demonstrates it in an isolated lab.

**Keep secrets out of private reports too.** Never attach state directories, private keys, relay tickets, `relay.json`, or console URLs containing credentials. Share only relevant log excerpts. Replace real node names and IP addresses with placeholders.

## Security boundaries

nagiori is an experimental VPN for isolated testing. The combination of automatic key exchange and additional authentication in v3 has not been independently audited. Keep production networks and sensitive data out of the test environment.

Each v3 node uses the first accepted configuration as its approval baseline. Local approval cannot undo overly broad initial grants or prevent local administrators from tampering with state. ACLs apply only to traffic crossing the VPN. There is no kill switch to block traffic that takes a normal route after the VPN stops. See [trust, revocation, and failure handling](docs/operations.md).
