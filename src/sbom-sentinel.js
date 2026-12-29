// SBOM Sentinel: offline CycloneDX JSON SBOM risk triage.
// Zero dependencies. No network calls. No live vulnerability or KEV feed:
// known-exploited matching only uses a list the caller supplies.

const PRERELEASE = /(?:^|[-.+])(alpha|beta|rc|dev|preview|snapshot)\d*(?:[-.]|$)/i;
const COPYLEFT = /\b(A?GPL|LGPL)(?:-|$|\s)/i;

function licenseNames(component) {
  const out = [];
  for (const entry of component.licenses ?? []) {
    if (typeof entry?.expression === 'string') out.push(entry.expression);
    const lic = entry?.license;
    if (typeof lic?.id === 'string') out.push(lic.id);
    else if (typeof lic?.name === 'string') out.push(lic.name);
  }
  return out;
}

export function parseSbom(input) {
  const doc = typeof input === 'string' ? JSON.parse(input) : input;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new TypeError('SBOM must be a CycloneDX JSON object');
  }
  if (doc.bomFormat !== undefined && doc.bomFormat !== 'CycloneDX') {
    throw new TypeError(`unsupported bomFormat: ${doc.bomFormat}`);
  }
  if (!Array.isArray(doc.components)) {
    throw new TypeError('SBOM must contain a components array');
  }
  const components = doc.components.map((c, i) => {
    if (!c || typeof c !== 'object') throw new TypeError(`components[${i}] must be an object`);
    return {
      name: typeof c.name === 'string' ? c.name : '',
      version: typeof c.version === 'string' ? c.version : '',
      purl: typeof c.purl === 'string' ? c.purl : '',
      hashes: Array.isArray(c.hashes)
        ? c.hashes.filter((h) => h && typeof h === 'object')
            .map((h) => ({ alg: String(h.alg ?? ''), value: String(h.content ?? h.value ?? '') }))
        : [],
      licenses: licenseNames(c),
      scope: typeof c.scope === 'string' ? c.scope : '',
      bomRef: typeof c['bom-ref'] === 'string' ? c['bom-ref'] : '',
      type: typeof c.type === 'string' ? c.type : '',
      group: typeof c.group === 'string' ? c.group : '',
    };
  });
  const dependencies = Array.isArray(doc.dependencies)
    ? doc.dependencies.filter((d) => d && typeof d.ref === 'string')
        .map((d) => ({ ref: d.ref, dependsOn: Array.isArray(d.dependsOn) ? d.dependsOn.filter((x) => typeof x === 'string') : [] }))
    : [];
  return {
    specVersion: typeof doc.specVersion === 'string' ? doc.specVersion : '',
    metadataComponentRef: doc.metadata?.component?.['bom-ref'] ?? '',
    components,
    dependencies,
  };
}

// Longest dependency chain per ref. Cycle-safe: a ref already on the
// current path contributes no further depth.
export function dependencyDepths(parsed) {
  const graph = new Map(parsed.dependencies.map((d) => [d.ref, d.dependsOn]));
  const memo = new Map();
  const depth = (ref, path) => {
    if (path.has(ref)) return 0;
    if (memo.has(ref)) return memo.get(ref);
    path.add(ref);
    const children = graph.get(ref) ?? [];
    const value = children.length ? 1 + Math.max(...children.map((c) => depth(c, path))) : 0;
    path.delete(ref);
    memo.set(ref, value);
    return value;
  };
  const depths = new Map();
  for (const ref of graph.keys()) depths.set(ref, depth(ref, new Set()));
  return depths;
}

function gradeFor(score) {
  if (score >= 70) return 'F';
  if (score >= 45) return 'D';
  if (score >= 25) return 'C';
  if (score >= 10) return 'B';
  return 'A';
}

export function analyzeSbom(input, options = {}) {
  const parsed = parseSbom(input);
  const knownExploited = Array.isArray(options.knownExploited) ? options.knownExploited : [];
  const depthThreshold = Number.isFinite(options.depthThreshold) ? options.depthThreshold : 3;
  const findings = [];
  const add = (id, severity, points, component, evidence, mitre) =>
    findings.push({ id, severity, points, component, evidence, mitre });

  const byName = new Map();
  for (const c of parsed.components) {
    const key = c.name.toLowerCase();
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push(c);
  }
  for (const [name, group] of byName) {
    const versions = [...new Set(group.map((c) => c.version).filter(Boolean))];
    if (versions.length > 1) {
      add('duplicate-versions', 'medium', 10, name,
        `${group.length} entries with versions ${versions.join(', ')}: pin one version and remove the rest`,
        ['T1195.002']);
    }
  }

  const depths = dependencyDepths(parsed);
  let maxDepth = 0;
  for (const c of parsed.components) {
    const label = c.name || '(unnamed component)';
    if (!c.version) add('missing-version', 'medium', 8, label, 'no version field: cannot match advisories reliably', ['T1195.002']);
    if (!c.hashes.length) add('missing-hashes', 'low', 5, label, 'no hashes: artifact integrity cannot be verified from the SBOM', ['T1195.002']);
    if (!c.licenses.length) add('missing-license', 'low', 4, label, 'no license declared', ['T1195.002']);
    for (const lic of c.licenses) {
      if (COPYLEFT.test(lic)) {
        add('copyleft-license-review', 'medium', 6, label,
          `license "${lic}" flagged for copyleft review (flag only, not legal advice)`, ['T1195.002']);
      }
    }
    if (c.version && PRERELEASE.test(c.version)) {
      add('prerelease-version', 'medium', 6, label, `version ${c.version} looks like a pre-release build`, ['T1195.002', 'T1190']);
    }
    if (!c.purl) add('missing-purl', 'low', 4, label, 'no package URL (purl): ecosystem identity is ambiguous', ['T1195.002']);
    for (const entry of knownExploited) {
      if (!entry || typeof entry.name !== 'string') continue;
      if (entry.name.toLowerCase() !== c.name.toLowerCase()) continue;
      if (entry.version && entry.version !== c.version) continue;
      add('known-exploited-match', 'critical', 40, label,
        `matches caller-supplied known-exploited entry ${entry.cve ?? '(no CVE id supplied)'} at version ${c.version || '(unknown)'}: patch or remove first`,
        ['T1190', 'T1195.002']);
    }
    const d = c.bomRef ? (depths.get(c.bomRef) ?? 0) : 0;
    maxDepth = Math.max(maxDepth, d);
    if (d > depthThreshold) {
      add('deep-transitive-chain', 'medium', 8, label,
        `dependency chain depth ${d} exceeds threshold ${depthThreshold}: deep transitive risk is hard to audit`,
        ['T1195.002']);
    }
  }

  findings.sort((a, b) => b.points - a.points || a.component.localeCompare(b.component));
  const rawScore = findings.reduce((sum, f) => sum + f.points, 0);
  const score = Math.min(100, rawScore);
  const summary = {};
  for (const f of findings) summary[f.id] = (summary[f.id] ?? 0) + 1;
  return {
    score,
    rawScore,
    grade: gradeFor(score),
    componentCount: parsed.components.length,
    maxDepth,
    findings,
    summary,
    components: parsed.components,
    note: 'Offline triage only. Known-exploited matching uses the caller-supplied list; no live KEV or advisory feed is integrated.',
  };
}

export function formatReport(result) {
  const lines = [
    `SBOM Sentinel risk score: ${result.score}/100 (grade ${result.grade}, raw points ${result.rawScore})`,
    `Components: ${result.componentCount}  Max dependency depth: ${result.maxDepth}  Findings: ${result.findings.length}`,
    result.note,
    '',
  ];
  for (const f of result.findings) {
    lines.push(`[${f.severity.toUpperCase()} +${f.points}] ${f.id} :: ${f.component}`);
    lines.push(`  evidence: ${f.evidence}`);
    lines.push(`  MITRE ATT&CK: ${f.mitre.join(', ')}`);
  }
  if (!result.findings.length) lines.push('No findings. Keep the SBOM regenerated in CI so it stays true.');
  return lines.join('\n');
}
