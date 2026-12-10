# Contributing

Use a feature branch, include regression tests, and explain security
and compatibility implications in pull requests. Never submit secrets,
private targets, customer data or unapproved scanning results.

Contributions are accepted under Apache-2.0. By signing off a commit
with git commit -s, contributors certify the Developer Certificate of
Origin 1.1 (https://developercertificate.org/). Only submit material
you have the right to contribute. Preserve third-party notices.

Report suspected vulnerabilities privately rather than in public issues.

## Contribution workflow

Fork the repository, create a feature branch, make a focused change with
signed-off commits, and open a pull request against main. Explain the
motivation, tests, limitations and security impact. Maintainers review
changes before merging; passing CI is necessary but not sufficient.
Do not run untrusted contributions on production or maintainer-owned hosts.
Use disposable test environments and authorized fixtures only.

Use Issues for sanitized bugs and test reports, Discussions when available
for questions and proposals, and SECURITY.md for confidential reports.
