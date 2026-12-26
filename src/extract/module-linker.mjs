import path from 'node:path';
import { parseSync } from 'oxc-parser';
import { unwrapExpr, unwrapCallee, getStaticString, getPropertyKeyName, getCalleeName } from './ast-utils.mjs';
import {
  extractFromCode,
  extractTsLiteralMembers,
  tsTypeToSimple,
  getTsTypeName,
  applyTsUtilityType,
  parseGraphqlString,
  isValidBasePrefix
} from './ast-extractor.mjs';
import { collectProgramCallSiteSchemas, mergeCallArgShape } from './callsite-schema.mjs';

const BASE_URL_PROP_KEYS = new Set(['baseURL', 'baseUrl', 'prefix', 'apiPrefix', 'gatewayPrefix', 'urlPrefix']);
const CLIENT_FACTORY_RE = /^(create|createRequest|createHttp|createClient|HttpClient|Axios)$/i;
const RESOLVE_EXTS = [
  '',
  '.ts',
  '.tsx',
  '.d.ts',
  '.js',
  '.mjs',
  '.cjs',
  '.jsx',
  '/index.ts',
  '/index.tsx',
  '/index.d.ts',
  '/index.js',
  '/index.mjs'
];

export function normalizeModuleKey(filename = '') {
  return String(filename || '')
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '');
}

function resolveModuleSpecifier(fromKey, specifier, moduleKeys) {
  if (!specifier || typeof specifier !== 'string') return null;
  const spec = specifier.trim();
  const candidates = [];

  if (spec.startsWith('./') || spec.startsWith('../') || spec === '.' || spec === '..') {
    const dir = path.posix.dirname(fromKey);
    const joined = dir === '.' ? spec : path.posix.join(dir, spec);
    candidates.push(normalizeModuleKey(path.posix.normalize(joined)));
  } else if (spec.startsWith('@/') || spec.startsWith('~/')) {
    const rest = spec.slice(2);
    candidates.push(normalizeModuleKey(`src/${rest}`));
    candidates.push(normalizeModuleKey(rest));
  } else if (spec.startsWith('/')) {
    candidates.push(normalizeModuleKey(spec));
  } else if (spec.startsWith('src/')) {
    candidates.push(normalizeModuleKey(spec));
  } else {
    return null; // Bare npm package (e.g. 'axios', 'react')
  }

  for (const base of candidates) {
    if (!base) continue;
    for (const ext of RESOLVE_EXTS) {
      const hit = `${base}${ext}`;
      if (moduleKeys.has(hit)) return hit;
    }
    // TS ESM convention: import './foo.js' referring to 'foo.ts' / 'foo.tsx'
    if (/\.(m?js|cjs)$/i.test(base)) {
      const stripped = base.replace(/\.(m?js|cjs)$/i, '');
      for (const ext of ['.ts', '.tsx', '.jsx', '.js', '.mjs']) {
        const hit = `${stripped}${ext}`;
        if (moduleKeys.has(hit)) return hit;
      }
    }
  }
  return null;
}

function evalSimpleConstExpr(rawNode, localStrings) {
  const node = unwrapExpr(rawNode);
  if (!node) return null;
  const staticStr = getStaticString(node);
  if (staticStr !== null) return staticStr;
  if (node.type === 'Identifier' && localStrings.has(node.name)) {
    return localStrings.get(node.name);
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const l = evalSimpleConstExpr(node.left, localStrings);
    const r = evalSimpleConstExpr(node.right, localStrings);
    if (l !== null && r !== null) return `${l}${r}`;
  }
  return null;
}

function extractClientFromExpr(rawNode, localStrings) {
  const init = unwrapExpr(rawNode);
  if (!init || (init.type !== 'CallExpression' && init.type !== 'NewExpression')) return null;
  const callee = unwrapCallee(init.callee);
  const calleeName = getCalleeName(callee);
  if (!CLIENT_FACTORY_RE.test(calleeName)) return null;
  const cfgObj = unwrapExpr(init.arguments?.[0]);
  if (cfgObj?.type !== 'ObjectExpression') return null;
  for (const prop of cfgObj.properties || []) {
    if (prop.type !== 'Property') continue;
    const k = getPropertyKeyName(prop.key);
    if (!k || !BASE_URL_PROP_KEYS.has(k)) continue;
    const val = evalSimpleConstExpr(prop.value, localStrings);
    if (val && isValidBasePrefix(val)) {
      return { prefix: val, dynamic: false };
    }
  }
  return null;
}

function extractObjectMapFromExpr(rawNode, localStrings) {
  const init = unwrapExpr(rawNode);
  if (!init || init.type !== 'ObjectExpression') return null;
  const map = new Map();
  for (const prop of init.properties || []) {
    if (prop.type !== 'Property') continue;
    const k = getPropertyKeyName(prop.key);
    if (!k) continue;
    const val = evalSimpleConstExpr(prop.value, localStrings);
    if (val !== null) map.set(k, val);
  }
  return map.size > 0 ? map : null;
}

function indexProgramExports(program, code, fileKey) {
  /** @type {Map<string, any>} */
  const locals = new Map();
  /** @type {Map<string, string>} */
  const localStrings = new Map();
  /** @type {Map<string, any>} */
  const exports = new Map();
  /** @type {any} */
  let defaultExport = null;
  /** @type {Array<{ source: string, imported: string, exported: string }>} */
  const reExportNamed = [];
  /** @type {string[]} */
  const reExportAll = [];
  /** @type {Array<{ source: string, specifiers: Array<{ kind: string, imported: string, local: string }> }>} */
  const imports = [];
  /** @type {Map<string, any>} */
  const ambientNamespaces = new Map();

  const indexNamespaceBlock = (nsPrefix, stmts) => {
    for (const stmt of stmts || []) {
      const inner = stmt?.type === 'ExportNamedDeclaration' ? stmt.declaration : stmt;
      if (!inner) continue;
      if (inner.type === 'TSInterfaceDeclaration' && inner.id?.name) {
        const fields = extractTsLiteralMembers(inner.body?.body || [], code);
        const extendsNames = [];
        for (const h of inner.extends || []) {
          const baseName = getTsTypeName(h?.expression);
          if (baseName) extendsNames.push(baseName);
        }
        const qName = `${nsPrefix}.${inner.id.name}`;
        const rec = { kind: 'tsInterface', fields, extendsNames };
        locals.set(qName, rec);
        ambientNamespaces.set(qName, rec);
      } else if (inner.type === 'TSTypeAliasDeclaration' && inner.id?.name && inner.typeAnnotation) {
        const qName = `${nsPrefix}.${inner.id.name}`;
        const rec = { kind: 'tsTypeAlias', typeNode: inner.typeAnnotation, code };
        locals.set(qName, rec);
        ambientNamespaces.set(qName, rec);
      } else if (inner.type === 'TSModuleDeclaration' && inner.id?.type === 'Identifier' && inner.body?.type === 'TSModuleBlock') {
        indexNamespaceBlock(`${nsPrefix}.${inner.id.name}`, inner.body.body);
      }
    }
  };

  const recordDecl = (decl, isExported) => {
    if (!decl) return;
    if (decl.type === 'VariableDeclaration') {
      for (const d of decl.declarations || []) {
        if (d.type !== 'VariableDeclarator' || d.id?.type !== 'Identifier' || !d.init) continue;
        const name = d.id.name;
        const strVal = evalSimpleConstExpr(d.init, localStrings);
        if (strVal !== null) {
          localStrings.set(name, strVal);
          const gql = parseGraphqlString(strVal);
          const rec = { kind: 'string', value: strVal, gql: gql || undefined };
          locals.set(name, rec);
          if (isExported) exports.set(name, rec);
          continue;
        }
        const objMap = extractObjectMapFromExpr(d.init, localStrings);
        if (objMap) {
          const rec = { kind: 'object', value: objMap };
          locals.set(name, rec);
          if (isExported) exports.set(name, rec);
          continue;
        }
        const client = extractClientFromExpr(d.init, localStrings);
        if (client) {
          const rec = { kind: 'client', value: client };
          locals.set(name, rec);
          if (isExported) exports.set(name, rec);
          continue;
        }
        const initFn = unwrapExpr(d.init);
        if (initFn?.type === 'ArrowFunctionExpression' || initFn?.type === 'FunctionExpression') {
          const rec = { kind: 'fn', localName: name, fnNode: initFn };
          locals.set(name, rec);
          if (isExported) exports.set(name, rec);
        }
      }
      return;
    }

    if (decl.type === 'FunctionDeclaration' && decl.id?.name) {
      const rec = { kind: 'fn', localName: decl.id.name, fnNode: decl };
      locals.set(decl.id.name, rec);
      if (isExported) exports.set(decl.id.name, rec);
      return;
    }

    if (decl.type === 'TSEnumDeclaration' && decl.id?.name) {
      const map = new Map();
      for (const member of decl.members || []) {
        const k = getPropertyKeyName(member.id);
        const sval = getStaticString(member.initializer);
        if (k && sval !== null) map.set(k, sval);
      }
      if (map.size > 0) {
        const rec = { kind: 'object', value: map };
        locals.set(decl.id.name, rec);
        if (isExported) exports.set(decl.id.name, rec);
      }
      return;
    }

    if (decl.type === 'TSInterfaceDeclaration' && decl.id?.name) {
      const fields = extractTsLiteralMembers(decl.body?.body || [], code);
      const extendsNames = [];
      for (const h of decl.extends || []) {
        const baseName = getTsTypeName(h?.expression);
        if (baseName) extendsNames.push(baseName);
      }
      const rec = { kind: 'tsInterface', fields, extendsNames };
      locals.set(decl.id.name, rec);
      if (isExported) exports.set(decl.id.name, rec);
      return;
    }

    if (decl.type === 'TSTypeAliasDeclaration' && decl.id?.name && decl.typeAnnotation) {
      const rec = { kind: 'tsTypeAlias', typeNode: decl.typeAnnotation, code };
      locals.set(decl.id.name, rec);
      if (isExported) exports.set(decl.id.name, rec);
      return;
    }

    if (decl.type === 'TSModuleDeclaration' && decl.id?.type === 'Identifier' && decl.body?.type === 'TSModuleBlock') {
      indexNamespaceBlock(decl.id.name, decl.body.body);
    }
  };

  for (const stmt of program?.body || []) {
    if (!stmt) continue;
    if (stmt.type === 'ImportDeclaration' && stmt.source?.type === 'Literal' && typeof stmt.source.value === 'string') {
      const specs = [];
      for (const sp of stmt.specifiers || []) {
        if (sp.type === 'ImportDefaultSpecifier' && sp.local?.name) {
          specs.push({ kind: 'default', imported: 'default', local: sp.local.name });
        } else if (sp.type === 'ImportSpecifier' && sp.local?.name) {
          const impName = getPropertyKeyName(sp.imported) || sp.local.name;
          specs.push({ kind: 'named', imported: impName, local: sp.local.name });
        } else if (sp.type === 'ImportNamespaceSpecifier' && sp.local?.name) {
          specs.push({ kind: 'namespace', imported: '*', local: sp.local.name });
        }
      }
      if (specs.length > 0) {
        imports.push({ source: stmt.source.value, specifiers: specs });
      }
      continue;
    }

    if (stmt.type === 'ExportNamedDeclaration') {
      if (stmt.declaration) {
        recordDecl(stmt.declaration, true);
      }
      if (stmt.source?.type === 'Literal' && typeof stmt.source.value === 'string') {
        for (const sp of stmt.specifiers || []) {
          if (sp.type !== 'ExportSpecifier') continue;
          const imp = getPropertyKeyName(sp.local);
          const exp = getPropertyKeyName(sp.exported);
          if (imp && exp) reExportNamed.push({ source: stmt.source.value, imported: imp, exported: exp });
        }
      } else {
        for (const sp of stmt.specifiers || []) {
          if (sp.type !== 'ExportSpecifier') continue;
          const loc = getPropertyKeyName(sp.local);
          const exp = getPropertyKeyName(sp.exported);
          if (loc && exp && locals.has(loc)) {
            exports.set(exp, locals.get(loc));
          }
        }
      }
      continue;
    }

    if (stmt.type === 'ExportAllDeclaration' && stmt.source?.type === 'Literal' && typeof stmt.source.value === 'string') {
      reExportAll.push(stmt.source.value);
      continue;
    }

    if (stmt.type === 'ExportDefaultDeclaration' && stmt.declaration) {
      const d = unwrapExpr(stmt.declaration);
      if (d?.type === 'Identifier' && locals.has(d.name)) {
        defaultExport = locals.get(d.name);
      } else if (
        d?.type === 'FunctionDeclaration' ||
        d?.type === 'FunctionExpression' ||
        d?.type === 'ArrowFunctionExpression'
      ) {
        defaultExport = { kind: 'fn', localName: d.id?.name || 'default', fnNode: d };
      } else {
        const client = extractClientFromExpr(d, localStrings);
        if (client) defaultExport = { kind: 'client', value: client };
        else {
          const objMap = extractObjectMapFromExpr(d, localStrings);
          if (objMap) defaultExport = { kind: 'object', value: objMap };
          else {
            const sval = evalSimpleConstExpr(d, localStrings);
            if (sval !== null) defaultExport = { kind: 'string', value: sval, gql: parseGraphqlString(sval) || undefined };
          }
        }
      }
      continue;
    }

    recordDecl(stmt, false);
  }

  return {
    fileKey,
    code,
    locals,
    exports,
    defaultExport,
    reExportNamed,
    reExportAll,
    imports,
    ambientNamespaces
  };
}

/**
 * Link cross-file ES module exports/imports (barrel re-exports, path aliases, shared axios clients,
 * API path constants, GraphQL fragments, and transitive TypeScript interfaces/type aliases)
 * and run `extractFromCode` once per file reusing parsed ASTs.
 *
 * @param {Array<{ filename: string, code: string, evidenceTag?: string, gateSource?: string, parsedProgram?: any, skipChunkDiscovery?: boolean }>} fileEntries
 * @param {{ defaultEvidenceTag?: string }} [options]
 */
export function extractFromModuleGraph(fileEntries, options = {}) {
  const normalizedEntries = [];
  /** @type {Map<string, any>} */
  const moduleIndex = new Map();
  const moduleKeys = new Set();
  /** @type {Map<string, { record: any, ownerFile: string }>} */
  const ambientTsTypes = new Map();

  // Phase 1: Single-parse each file & harvest top-level exports + imports + ambient namespaces
  for (const entry of fileEntries || []) {
    const filename = entry.filename;
    const code = entry.code || '';
    const fileKey = normalizeModuleKey(filename);
    let program = entry.parsedProgram || null;

    if (!program && !filename.endsWith('.vue')) {
      try {
        program = parseSync(filename, code, { sourceType: 'unambiguous' }).program;
      } catch {
        program = null;
      }
    }

    normalizedEntries.push({
      ...entry,
      fileKey,
      parsedProgram: program
    });

    if (program) {
      moduleKeys.add(fileKey);
      const indexed = indexProgramExports(program, code, fileKey);
      moduleIndex.set(fileKey, indexed);
      for (const [qName, rec] of indexed.ambientNamespaces.entries()) {
        ambientTsTypes.set(qName, { record: rec, ownerFile: fileKey });
      }
    }
  }

  /**
   * Resolve a named or default export across direct exports, named re-exports, and `export * from`.
   */
  function resolveExport(fileKey, exportName, visited = new Set()) {
    const visitKey = `${fileKey}::${exportName}`;
    if (visited.has(visitKey)) return null;
    const mod = moduleIndex.get(fileKey);
    if (!mod) return null;
    const nextVisited = new Set(visited);
    nextVisited.add(visitKey);

    if (exportName === 'default') {
      if (mod.defaultExport) return { record: mod.defaultExport, ownerFile: fileKey };
    } else if (mod.exports.has(exportName)) {
      return { record: mod.exports.get(exportName), ownerFile: fileKey };
    }

    for (const re of mod.reExportNamed) {
      if (re.exported === exportName) {
        const targetKey = resolveModuleSpecifier(fileKey, re.source, moduleKeys);
        if (targetKey) {
          const hit = resolveExport(targetKey, re.imported, nextVisited);
          if (hit) return hit;
        }
      }
    }

    if (exportName !== 'default') {
      for (const src of mod.reExportAll) {
        const targetKey = resolveModuleSpecifier(fileKey, src, moduleKeys);
        if (targetKey) {
          const hit = resolveExport(targetKey, exportName, nextVisited);
          if (hit) return hit;
        }
      }
    }

    return null;
  }

  function resolveSymbolInModule(fileKey, localName, visited = new Set()) {
    const mod = moduleIndex.get(fileKey);
    if (!mod) return null;
    if (mod.locals.has(localName)) {
      return { record: mod.locals.get(localName), ownerFile: fileKey };
    }
    for (const imp of mod.imports) {
      for (const sp of imp.specifiers) {
        if (sp.local === localName && sp.kind !== 'namespace') {
          const targetKey = resolveModuleSpecifier(fileKey, imp.source, moduleKeys);
          if (targetKey) return resolveExport(targetKey, sp.imported, visited);
        }
      }
    }
    if (ambientTsTypes.has(localName)) {
      return ambientTsTypes.get(localName);
    }
    return null;
  }

  function resolveTsNodeFields(ownerFile, typeNode, visited = new Set()) {
    if (!typeNode) return null;
    const mod = moduleIndex.get(ownerFile);
    const simple = tsTypeToSimple(typeNode, mod?.code || '');
    if (simple.type === 'object' && simple.fields) {
      return simple.fields;
    }
    if (simple.type === 'ref' && simple.refName) {
      if (simple.typeArgs?.length > 0) {
        const utilFields = applyTsUtilityType(simple.refName, simple.typeArgs, (argNode) =>
          resolveTsNodeFields(ownerFile, argNode, visited)
        );
        if (utilFields) return utilFields;
      }
      return resolveTsSymbolFields(ownerFile, simple.refName, visited);
    }
    if (simple.type === 'intersection' && Array.isArray(simple.members)) {
      let merged = {};
      let found = false;
      for (const m of simple.members) {
        const sub = resolveTsNodeFields(ownerFile, m, visited);
        if (sub && Object.keys(sub).length > 0) {
          merged = { ...merged, ...sub };
          found = true;
        }
      }
      return found ? merged : null;
    }
    return null;
  }

  function resolveTsRecordFields(ownerFile, record, visited = new Set()) {
    if (!record) return null;
    if (record.kind === 'tsInterface') {
      let merged = {};
      for (const baseName of record.extendsNames || []) {
        const baseFields = resolveTsSymbolFields(ownerFile, baseName, visited);
        if (baseFields) merged = { ...merged, ...baseFields };
      }
      return { ...merged, ...(record.fields || {}) };
    }
    if (record.kind === 'tsTypeAlias') {
      return resolveTsNodeFields(ownerFile, record.typeNode, visited);
    }
    return null;
  }

  function resolveTsSymbolFields(fileKey, symName, visited = new Set()) {
    const visitKey = `ts::${fileKey}::${symName}`;
    if (visited.has(visitKey)) return null;
    const nextVisited = new Set(visited);
    nextVisited.add(visitKey);
    const resolved = resolveSymbolInModule(fileKey, symName, nextVisited);
    if (!resolved) return null;
    return resolveTsRecordFields(resolved.ownerFile, resolved.record, nextVisited);
  }

  function collectNamespaceStrings(fileKey, visited = new Set()) {
    if (visited.has(fileKey)) return new Map();
    const mod = moduleIndex.get(fileKey);
    if (!mod) return new Map();
    const nextVisited = new Set(visited);
    nextVisited.add(fileKey);
    const out = new Map();
    for (const [expName, rec] of mod.exports.entries()) {
      if (rec.kind === 'string') out.set(expName, rec.value);
    }
    for (const re of mod.reExportNamed) {
      const targetKey = resolveModuleSpecifier(fileKey, re.source, moduleKeys);
      const hit = targetKey ? resolveExport(targetKey, re.imported) : null;
      if (hit?.record?.kind === 'string') out.set(re.exported, hit.record.value);
    }
    for (const src of mod.reExportAll) {
      const targetKey = resolveModuleSpecifier(fileKey, src, moduleKeys);
      if (targetKey) {
        for (const [k, v] of collectNamespaceStrings(targetKey, nextVisited).entries()) {
          if (!out.has(k)) out.set(k, v);
        }
      }
    }
    return out;
  }

  // Pre-resolve ambient .d.ts namespace types once for all modules in the graph
  const resolvedAmbientFields = new Map();
  for (const [qName, { record, ownerFile }] of ambientTsTypes.entries()) {
    const fields = resolveTsRecordFields(ownerFile, record);
    if (fields && Object.keys(fields).length > 0) {
      resolvedAmbientFields.set(qName, fields);
    }
  }

  // Pre-resolve intra-file & cross-chunk ESM call-site argument shapes in ONE pass per file
  // (reusing precomputed `fnNodeCallSites` in Phase 2 to avoid redundant AST walks, and keying
  // cross-chunk call sites strictly by exact exported `fnNode` AST reference to eliminate name collisions!)
  /** @type {Map<string, Map<any, Array<{ fields: Record<string, any>, nested: Record<string, any> }>>>} */
  const crossFileCallSiteArgs = new Map(); // ownerFile -> Map<fnNode, Array<shape>>
  /** @type {Map<string, Map<any, Array<{ fields: Record<string, any>, nested: Record<string, any> }>>>} */
  const precomputedFnNodeCallSitesByFile = new Map();
  for (const entry of normalizedEntries) {
    if (!entry.parsedProgram) continue;
    const mod = moduleIndex.get(entry.fileKey);
    /** @type {Map<string, { targetKey: string, imported: string }>} */
    const localImportTargets = new Map();
    if (mod && mod.imports.length > 0) {
      for (const imp of mod.imports) {
        const targetKey = resolveModuleSpecifier(entry.fileKey, imp.source, moduleKeys);
        if (!targetKey) continue;
        for (const sp of imp.specifiers) {
          if (sp.kind !== 'namespace') {
            localImportTargets.set(sp.local, { targetKey, imported: sp.imported });
          }
        }
      }
    }

    const { fnNodeCallSites, importedCallSites } = collectProgramCallSiteSchemas(entry.parsedProgram, {
      importedFnNames: localImportTargets.size > 0 ? new Set(localImportTargets.keys()) : null
    });
    precomputedFnNodeCallSitesByFile.set(entry.fileKey, fnNodeCallSites);

    for (const [localName, argShapes] of importedCallSites.entries()) {
      const targetInfo = localImportTargets.get(localName);
      if (!targetInfo) continue;
      const resolved = resolveExport(targetInfo.targetKey, targetInfo.imported);
      if (!resolved || resolved.record?.kind !== 'fn' || !resolved.record.fnNode) continue;
      const ownerFile = resolved.ownerFile;
      const targetFnNode = resolved.record.fnNode;
      if (!crossFileCallSiteArgs.has(ownerFile)) crossFileCallSiteArgs.set(ownerFile, new Map());
      const ownerMap = crossFileCallSiteArgs.get(ownerFile);
      if (!ownerMap.has(targetFnNode)) ownerMap.set(targetFnNode, []);
      const arr = ownerMap.get(targetFnNode);
      for (let i = 0; i < argShapes.length; i++) {
        if (argShapes[i]) arr[i] = mergeCallArgShape(arr[i], argShapes[i]);
      }
    }
  }

  function buildExternalBindingsForFile(fileKey) {
    const mod = moduleIndex.get(fileKey);
    const callSiteArgs = crossFileCallSiteArgs.get(fileKey) || null;
    if (!mod || (mod.imports.length === 0 && resolvedAmbientFields.size === 0 && !callSiteArgs)) return null;

    const stringConsts = new Map();
    const objectConsts = new Map();
    const clientBaseUrls = new Map();
    const tsResolvedFields = new Map(resolvedAmbientFields);
    const gqlStrings = new Map();

    for (const imp of mod.imports) {
      const targetKey = resolveModuleSpecifier(fileKey, imp.source, moduleKeys);
      if (!targetKey) continue;
      for (const sp of imp.specifiers) {
        if (sp.kind === 'namespace') {
          const nsMap = collectNamespaceStrings(targetKey);
          if (nsMap.size > 0) objectConsts.set(sp.local, nsMap);
          continue;
        }
        const resolved = resolveExport(targetKey, sp.imported);
        if (!resolved) continue;
        const { record, ownerFile } = resolved;
        if (record.kind === 'string') {
          stringConsts.set(sp.local, record.value);
          if (record.gql) gqlStrings.set(sp.local, record.gql);
        } else if (record.kind === 'object') {
          objectConsts.set(sp.local, record.value);
        } else if (record.kind === 'client') {
          clientBaseUrls.set(sp.local, record.value);
        } else if (record.kind === 'tsInterface' || record.kind === 'tsTypeAlias') {
          const fields = resolveTsRecordFields(ownerFile, record);
          if (fields && Object.keys(fields).length > 0) {
            tsResolvedFields.set(sp.local, fields);
          }
        }
      }
    }

    if (
      stringConsts.size === 0 &&
      objectConsts.size === 0 &&
      clientBaseUrls.size === 0 &&
      tsResolvedFields.size === 0 &&
      gqlStrings.size === 0 &&
      !callSiteArgs
    ) {
      return null;
    }

    return { stringConsts, objectConsts, clientBaseUrls, tsResolvedFields, gqlStrings, callSiteArgs: callSiteArgs || undefined };
  }

  // Phase 2: Extract capabilities per file with resolved cross-file externalBindings & cached ASTs
  const results = [];
  for (const entry of normalizedEntries) {
    const externalBindings = entry.parsedProgram ? buildExternalBindingsForFile(entry.fileKey) : null;
    const extracted = extractFromCode(entry.code, entry.filename, {
      evidenceTag: entry.evidenceTag || options.defaultEvidenceTag || 'bundle',
      gateSource: entry.gateSource,
      parsedProgram: entry.parsedProgram || undefined,
      externalBindings: externalBindings || undefined,
      precomputedFnNodeCallSites: precomputedFnNodeCallSitesByFile.get(entry.fileKey) || undefined,
      skipChunkDiscovery: Boolean(entry.skipChunkDiscovery)
    });
    results.push({ filename: entry.filename, extracted });
  }

  return results;
}
