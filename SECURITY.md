# Security Policy

Maintained by Cyberjay. This is a small defensive tool that runs fully
offline on SBOM files you supply.

## Reporting a vulnerability

Please open a GitHub issue describing the problem without including real
credentials, personal data, or a private SBOM from a production system.
For anything sensitive, use GitHub private vulnerability reporting on
this repo if enabled. Expect a best-effort response; there is no
bug-bounty programme for this repository.

## Scope notes

- The tool never fetches a live vulnerability, KEV, or license feed.
  Known-exploited matching only uses a list the caller supplies.
- Copyleft flags are review prompts, not legal advice.
- Do not treat a clean report as proof a component is safe. It only
  means the SBOM metadata passed these checks.
