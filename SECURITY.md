# Security

## Scope and intent

agent-trap is a **defensive** tool. It:

- runs only on infrastructure you own or are authorised to operate;
- only answers HTTP requests sent to it, with generated content;
- never executes code on, exploits, scans or "hacks back" the visitor's machine;
- issues fake credentials that are format-valid but valid nowhere. They exist only to be
  recognised when they come back.

Contributions that add offensive capabilities (payloads that execute on the attacker's side,
retaliation, active scanning of visitors) will not be accepted.

## Reporting a vulnerability

Please report security issues privately through
[GitHub Security Advisories](https://github.com/iam1980/agent-trap/security/advisories/new)
rather than in public issues. Include a description, the affected package or version, and steps to
reproduce. We aim to acknowledge reports within a few working days.

Especially relevant:

- anything that lets traffic to the trap harm the real site that deploys it (resource exhaustion,
  shadowing real routes, breaking requests);
- reading or tampering with captured data without the admin token;
- cross-site scripting in the dashboard (it displays attacker-controlled data);
- forging or predicting canary tokens or session identifiers.

## Operator guidance

- Keep the admin port (9090) and the dashboard private, and keep the generated admin token secret.
- Set `AGENT_TRAP_SECRET` yourself (or keep the data volume), so canary tokens keep verifying.
- The trap records request data (IPs, headers, submitted form fields). Treat it as security
  telemetry under your privacy obligations.
