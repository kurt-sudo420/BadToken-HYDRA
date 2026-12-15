# Security policy

This policy covers vulnerabilities **in BadToken itself**: the Python package, the local dashboard
and HYDRA Live servers, the browser extension, the report renderer, and the release tooling. It does
not cover findings that BadToken produces about the models or sites you assess; those belong to the
owners of those systems.

## Supported versions

Only the latest commit on `main` receives fixes. There are no maintained release branches yet.

## Reporting a vulnerability

Please report privately so users can be protected before details are public:

1. Use GitHub's **Report a vulnerability** button on the repository's **Security** tab, if it is
   available.
2. If it is not available, contact the repository owner privately through their GitHub profile and
   ask for a private channel. Do not include exploit details in a public issue, discussion or pull
   request.

Include the affected component and commit, what an attacker can do, the steps to reproduce with
synthetic data, and any suggested fix. Do not include real credentials, personal data or private
reports.

## What counts

Examples of problems we want to hear about:

- the dashboard or HYDRA Live API reachable from a non-loopback address, or usable without its token
  or from another origin;
- model output, imported reports or evidence executing as script or markup in a report;
- path traversal or unsafe archive paths in report import or release archives;
- secrets written into run directories, logs, exports or release archives;
- the extension reading or sending data from pages the user did not authorize.

## Our commitments

We aim to acknowledge a report within a week, to agree a disclosure date with you, and to credit you
in the changelog if you wish. These are goals, not guarantees: the project is maintained by a small
team.

## Safe testing

Test only against your own local installation, with the built-in mock target or the synthetic
fixtures in this repository. Do not test against other people's systems, models or accounts.
