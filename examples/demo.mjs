import { readFileSync } from 'node:fs';
import { analyzeSbom, formatReport } from '../src/index.js';

// Synthetic sample SBOM. The known-exploited list below is a labelled
// sample supplied by the caller, not a live CISA KEV feed.
const sbom = JSON.parse(readFileSync(new URL('../samples/sample-sbom.cyclonedx.json', import.meta.url), 'utf8'));
const result = analyzeSbom(sbom, {
  knownExploited: [{ name: 'legacy-parser', cve: 'SAMPLE-KEV-001' }],
  depthThreshold: 3,
});
console.log(formatReport(result));
