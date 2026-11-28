# Security architecture

Execution scope for this task is local synthetic fixtures only. No real model credentials, employer targets or cloud requests are needed. Existing scanner deployments remain operator-authorized testing tools.

Trust boundaries:

1. Browser pages and model responses are untrusted data. Never execute response text, interpolate it into shell commands, or render it as unsanitized report HTML.
2. Dashboard state mutations require loopback launch support, a per-server token and same-origin checks. Browser bridge separately checks extension/origin and target configuration. These are local safeguards, not enterprise authentication.
3. Native framework adapters may issue requests and load optional dependencies. Framework imports are not sandboxed plugins. Agent tool execution needs an actual isolated environment.
4. Evidence files and journals are operator-owned local artifacts. They can contain sensitive transcripts. SQLite has no built-in encryption here; use OS access controls, encrypted storage where needed, retention rules and reviewed redacted exports.

The new journal uses parameterized SQL, immutable hashed configuration identity, atomic `BEGIN IMMEDIATE` reservations and conservative uncertain-delivery accounting. Cancellation persists in the journal and rejects later reservations; it cannot recall a request already sent. Model endpoint/revision changes cannot silently reuse an execution journal. It records no API keys or prompt text.

The evidence contract hashes raw bundles, requires target-assistant text, complete control/attack/replay data, distinct request/conversation IDs and a clean benign control. Hashes detect content changes but do not authenticate the originating model. Framework labels and caller-supplied metadata remain untrusted until provenance is established. Conflicting observations are retained and marked inconclusive.

Open issues: uniform scope enforcement across CLI/API/browser; redirect/egress restriction for native clients; durable global job ownership; Garak and mutation-call hard budgets; multi-user authorization; evidence encryption/redaction policy; signed provenance. A loopback API and a budget ledger do not solve these by themselves.
