import semver from 'semver';
import type {
  DependencyGraph,
  DependencyGraphEdge,
  DependencyGraphNode,
  DuplicateVersionGroup,
  ExtractedDependency,
  ParsedLockfile,
  PeerDependencyConflict,
  ProjectDiscoveryResult,
} from '../types/dependency.js';

function detectCycles(adjacency: Map<string, string[]>): string[][] {
  const visited = new Set<string>();
  const stack = new Set<string>();
  const path: string[] = [];
  const cycles: string[][] = [];
  const seenSignatures = new Set<string>();

  const dfs = (node: string) => {
    visited.add(node);
    stack.add(node);
    path.push(node);

    for (const neighbor of adjacency.get(node) ?? []) {
      if (!visited.has(neighbor)) {
        dfs(neighbor);
      } else if (stack.has(neighbor)) {
        const idx = path.indexOf(neighbor);
        if (idx !== -1) {
          const cycle = [...path.slice(idx), neighbor];
          const sig = [...cycle].sort((a, b) => a.localeCompare(b)).join('->');
          if (!seenSignatures.has(sig)) {
            seenSignatures.add(sig);
            cycles.push(cycle);
          }
        }
      }
    }

    path.pop();
    stack.delete(node);
  };

  for (const node of adjacency.keys()) {
    if (!visited.has(node)) dfs(node);
  }

  return cycles;
}

export function renderMermaidDependencyGraph(
  graph: DependencyGraph,
  maxEdges = 35,
): string {
  const lines = ['flowchart TD'];
  const sanitizeId = (raw: string) =>
    `n_${raw.replace(/[^a-zA-Z0-9_]/g, '_')}`;
  const sanitizeLabel = (raw: string) => raw.replace(/"/g, "'");

  lines.push(`    ${sanitizeId(graph.rootId)}["${sanitizeLabel(graph.rootId)}"]`);

  let count = 0;
  for (const edge of graph.edges) {
    if (count >= maxEdges) break;
    lines.push(
      `    ${sanitizeId(edge.from)} -->|"${sanitizeLabel(edge.kind)}"| ${sanitizeId(edge.to)}`,
    );
    count++;
  }

  return lines.join('\n');
}

export function buildDependencyGraph(
  discovery: ProjectDiscoveryResult,
  lockfile: ParsedLockfile,
  extracted: ExtractedDependency[],
): DependencyGraph {
  const rootName = discovery.rootManifest.name ?? 'root';
  const rootId = `${rootName}@${discovery.rootManifest.version ?? '0.0.0'}`;

  const nodes = new Map<string, DependencyGraphNode>();
  const edges: DependencyGraphEdge[] = [];
  const adjacency = new Map<string, string[]>();

  nodes.set(rootId, {
    id: rootId,
    name: rootName,
    version: discovery.rootManifest.version ?? '0.0.0',
    isDirect: false,
    dependencyTypes: [],
    workspaceNames: discovery.workspaces.map((w) => w.name),
    parents: [],
    children: [],
    peerDependencies: {},
    installedOnDisk: true,
    installationSource: 'workspace',
  });

  const byName = new Map<string, ExtractedDependency[]>();
  for (const dep of extracted) {
    const existing = nodes.get(dep.id);
    const version = dep.resolvedVersion ?? dep.installedVersion ?? dep.declaredRange ?? 'unknown';
    if (!existing) {
      nodes.set(dep.id, {
        id: dep.id,
        name: dep.name,
        version,
        isDirect: dep.isDirect,
        dependencyTypes: [dep.dependencyType],
        workspaceNames: [...dep.workspaceNames],
        parents: [...dep.parentDependencies],
        children: [],
        peerDependencies: { ...dep.peerDependencies },
        installedOnDisk: dep.installedOnDisk,
        installationSource: dep.installationSource,
      });
    } else if (!existing.dependencyTypes.includes(dep.dependencyType)) {
      existing.dependencyTypes.push(dep.dependencyType);
    }

    const list = byName.get(dep.name) ?? [];
    list.push(dep);
    byName.set(dep.name, list);

    if (dep.isDirect) {
      edges.push({
        from: rootId,
        to: dep.id,
        requestedRange: dep.declaredRange ?? '*',
        kind: dep.dependencyType,
      });
      const rootChildren = nodes.get(rootId)!.children;
      if (!rootChildren.includes(dep.id)) rootChildren.push(dep.id);
      const adj = adjacency.get(rootId) ?? [];
      adj.push(dep.id);
      adjacency.set(rootId, adj);
    }
  }

  // Add transitive edges from lockfile
  const edgeKeys = new Set<string>(edges.map((e) => `${e.from}->${e.to}`));
  for (const node of nodes.values()) {
    if (node.id === rootId) continue;
    const lockEntry = lockfile.entries.get(node.id);
    if (!lockEntry) continue;

    const allChildSpecs = {
      ...lockEntry.dependencies,
      ...lockEntry.optionalDependencies,
    };
    for (const [childName, childRange] of Object.entries(allChildSpecs)) {
      const candidates = byName.get(childName) ?? [];
      const matched =
        candidates.find(
          (c) =>
            c.resolvedVersion &&
            semver.valid(c.resolvedVersion) &&
            semver.satisfies(c.resolvedVersion, childRange),
        ) ?? candidates[0];
      if (!matched) continue;

      const edgeSig = `${node.id}->${matched.id}`;
      if (!edgeKeys.has(edgeSig)) {
        edgeKeys.add(edgeSig);
        edges.push({
          from: node.id,
          to: matched.id,
          requestedRange: childRange,
          kind: 'transitive',
        });
        node.children.push(matched.id);
        const childNode = nodes.get(matched.id);
        if (childNode && !childNode.parents.includes(node.id)) {
          childNode.parents.push(node.id);
        }
        const adj = adjacency.get(node.id) ?? [];
        adj.push(matched.id);
        adjacency.set(node.id, adj);
      }
    }
  }

  const directPackageNames = [
    ...new Set(extracted.filter((d) => d.isDirect).map((d) => d.name)),
  ].sort((a, b) => a.localeCompare(b));

  const transitivePackageNames = [
    ...new Set(
      extracted
        .filter((d) => !d.isDirect)
        .map((d) => d.name)
        .filter((n) => !directPackageNames.includes(n)),
    ),
  ].sort((a, b) => a.localeCompare(b));

  // Shared dependencies (2+ distinct parents)
  const sharedDependencies: DependencyGraph['sharedDependencies'] = [];
  for (const node of nodes.values()) {
    if (node.id === rootId) continue;
    if (node.parents.length >= 2) {
      sharedDependencies.push({
        name: node.id,
        dependentsCount: node.parents.length,
        dependents: [...node.parents],
      });
    }
  }

  // Duplicate versions
  const duplicateVersions: DuplicateVersionGroup[] = [];
  for (const [pkgName, list] of byName.entries()) {
    const uniqueVersions = [
      ...new Set(list.map((d) => d.resolvedVersion).filter((v): v is string => Boolean(v))),
    ];
    if (uniqueVersions.length > 1) {
      duplicateVersions.push({
        packageName: pkgName,
        versions: uniqueVersions.sort((a, b) =>
          semver.valid(a) && semver.valid(b)
            ? semver.compare(a, b)
            : a.localeCompare(b),
        ),
        nodeIds: list.map((d) => d.id),
      });
    }
  }

  // Circular dependencies
  const circularChains = detectCycles(adjacency);

  // Peer dependency conflicts
  const peerConflicts: PeerDependencyConflict[] = [];
  for (const dep of extracted) {
    for (const [peerName, requiredRange] of Object.entries(dep.peerDependencies)) {
      const providers = byName.get(peerName) ?? [];
      if (providers.length === 0) {
        // Check root manifest peer/deps too
        const declaredPeer =
          discovery.rootManifest.dependencies?.[peerName] ??
          discovery.rootManifest.devDependencies?.[peerName];
        if (!declaredPeer) {
          peerConflicts.push({
            consumerName: dep.name,
            consumerVersion: dep.resolvedVersion ?? dep.declaredRange ?? 'unknown',
            peerName,
            requiredRange,
            installedVersion: null,
            reason: 'missing',
          });
        }
        continue;
      }

      const anyCompatible = providers.some((p) => {
        const ver = p.resolvedVersion ?? p.installedVersion;
        if (!ver || !semver.valid(ver)) return true;
        return semver.satisfies(ver, requiredRange, { includePrerelease: true });
      });

      if (!anyCompatible) {
        const actualVer =
          providers[0]?.resolvedVersion ?? providers[0]?.installedVersion ?? null;
        peerConflicts.push({
          consumerName: dep.name,
          consumerVersion: dep.resolvedVersion ?? dep.declaredRange ?? 'unknown',
          peerName,
          requiredRange,
          installedVersion: actualVer,
          reason: 'incompatible',
        });
      }
    }
  }

  const graph: DependencyGraph = {
    rootId,
    nodes,
    edges,
    directPackageNames,
    transitivePackageNames,
    sharedDependencies,
    duplicateVersions,
    circularChains,
    peerConflicts,
    mermaidSample: '',
  };
  graph.mermaidSample = renderMermaidDependencyGraph(graph);
  return graph;
}
