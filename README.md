# SBOM Sentinel

Offline CycloneDX JSON SBOM risk triage in zero-dependency Node.js
(>= 20, built-in `node:test`). Point it at a software bill of materials
and get an evidence-backed findings list with points, a capped risk
score, a grade, and MITRE ATT&CK mapping. No network calls, ever.

Supply-chain attacks land through components nobody inventoried. An SBOM
only helps if someone reads it critically: missing versions that cannot
be matched to advisories, missing hashes, duplicate versions of the same
library, pre-release builds in production, deep transitive chains, and
components matching a known-exploited list. SBOM Sentinel checks exactly
those signals and explains every point.

## What it checks

| Finding | Points | Why it matters |
|---|---:|---|
| Known-exploited match (caller-supplied list) | 40 | Patch or remove first |
| Duplicate name, multiple versions | 10 | Pin one version; the old copy is forgotten risk |
| Missing version | 8 | Cannot match advisories reliably |
| Deep transitive chain (depth over threshold, default 3) | 8 | Hard to audit, easy to hide in |
| Copyleft license (GPL/AGPL/LGPL) review flag | 6 | Review prompt only, not legal advice |
| Pre-release version (alpha/beta/rc/dev) | 6 | Unstable code in a release SBOM |
| Missing hashes | 5 | Artifact integrity cannot be verified |
| Missing license | 4 | Unknown obligations |
| Missing purl | 4 | Ecosystem identity is ambiguous |

Score is capped at 100 (raw points kept). Grades: A (0-9), B (10-24),
C (25-44), D (45-69), F (70+).

## Demo (real output, synthetic sample SBOM)

The sample in `samples/sample-sbom.cyclonedx.json` is synthetic and
labelled as such. The known-exploited entry in `examples/demo.mjs` is a
labelled sample (`SAMPLE-KEV-001`) supplied by the caller. There is no
live CISA KEV or advisory feed in this tool.

```console
$ node examples/demo.mjs
SBOM Sentinel risk score: 96/100 (grade F, raw points 96)
Components: 10  Max dependency depth: 4  Findings: 10
Offline triage only. Known-exploited matching uses the caller-supplied list; no live KEV or advisory feed is integrated.

[CRITICAL +40] known-exploited-match :: legacy-parser
  evidence: matches caller-supplied known-exploited entry SAMPLE-KEV-001 at version 0.9.0-beta.2: patch or remove first
  MITRE ATT&CK: T1190, T1195.002
[MEDIUM +10] duplicate-versions :: dup-lib
  evidence: 2 entries with versions 1.0.0, 1.2.0: pin one version and remove the rest
  MITRE ATT&CK: T1195.002
[MEDIUM +8] deep-transitive-chain :: deep-a
  evidence: dependency chain depth 4 exceeds threshold 3: deep transitive risk is hard to audit
  MITRE ATT&CK: T1195.002
[MEDIUM +8] missing-version :: mystery-lib
  evidence: no version field: cannot match advisories reliably
  MITRE ATT&CK: T1195.002
[MEDIUM +6] copyleft-license-review :: legacy-parser
  evidence: license "GPL-3.0-only" flagged for copyleft review (flag only, not legal advice)
  MITRE ATT&CK: T1195.002
[MEDIUM +6] prerelease-version :: legacy-parser
  evidence: version 0.9.0-beta.2 looks like a pre-release build
  MITRE ATT&CK: T1195.002, T1190
[LOW +5] missing-hashes :: legacy-parser
  evidence: no hashes: artifact integrity cannot be verified from the SBOM
  MITRE ATT&CK: T1195.002
[LOW +5] missing-hashes :: mystery-lib
  evidence: no hashes: artifact integrity cannot be verified from the SBOM
  MITRE ATT&CK: T1195.002
[LOW +4] missing-license :: mystery-lib
  evidence: no license declared
  MITRE ATT&CK: T1195.002
[LOW +4] missing-purl :: mystery-lib
  evidence: no package URL (purl): ecosystem identity is ambiguous
  MITRE ATT&CK: T1195.002
```

## Usage

```js
import { analyzeSbom, formatReport } from './src/index.js';

const result = analyzeSbom(sbomJson, {
  // Caller-supplied, KEV-style. Build it from your own KEV/advisory
  // snapshot; this tool does not fetch one.
  knownExploited: [{ name: 'legacy-parser', cve: 'SAMPLE-KEV-001' }],
  depthThreshold: 3,
});
console.log(formatReport(result));
```

Parsed per component: name, version, purl, hashes, licenses (id, name,
or SPDX expression), scope, bom-ref, type, group. Dependency depth is
computed from the CycloneDX `dependencies` graph and is cycle-safe.

## Framework mapping

| Framework | Mapping |
|---|---|
| MITRE ATT&CK | T1195.002 Compromise Software Supply Chain; T1190 Exploit Public-Facing Application (known-exploited and pre-release exposure) |
| NIST SSDF | PW.4 / PS.3: reuse and archive component provenance; verify third-party components |
| CISA SBOM guidance | Minimum elements: component identity, version, hashes, licenses, dependency relationships |
| OWASP SCVS | Component analysis and license compliance checks |

## Tests

```bash
npm test   # 18 tests, node:test, no dependencies to install
```

CI runs the suite on Node 20 and 22 (`.github/workflows/ci.yml`).

## Limitations

- Offline by design: no live KEV, CVE, or license feed is integrated.
  Known-exploited matching is only as good as the list you supply, and
  matches on component name (plus version when you provide one), so
  review name collisions across ecosystems using the purl.
- Copyleft flags are review prompts, not legal advice.
- A clean report means the SBOM metadata passed these checks. It does
  not prove any component is free of vulnerabilities. Regenerate the
  SBOM in CI so it stays true, and pair this with a real advisory
  scanner for CVE matching.
- CycloneDX JSON only; SPDX input is rejected loudly rather than
  silently misread.

## Author

Cyberjay, blue-team portfolio. Know what you ship, then prove it.
