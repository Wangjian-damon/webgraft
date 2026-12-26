import { parseSync } from 'oxc-parser';
import { normalizeMethod, splitIdentifierWords } from '../ir/schema.mjs';
import { KNOWN_API_PREFIX_RE, STATIC_ASSET_EXT_RE, unwrapExpr, unwrapCallee, getStaticString, getPropertyKeyName, getCalleeName, getCalleeObjectName, walkAst, buildLineOffsets, spanFromNode, snippetFromNode } from './ast-utils.mjs';
import { extractWebpackChunkMaps } from './chunk-discovery.mjs';
import { createPermissionGateCollector } from './permission-gates.mjs';
import { collectProgramCallSiteSchemas, mergeCallArgShape } from './callsite-schema.mjs';

const NON_API_UI_RUNTIME_CALLEES = new Set([
  'createElement',
  'createVNode',
  'createElementVNode',
  'createTextVNode',
  'createBlock',
  'openBlock',
  'toDisplayString',
  'jsx',
  'jsxs',
  'jsxDEV',
  'useState',
  'useEffect',
  'useMemo',
  'useCallback',
  'useRef',
  'useContext',
  'resolveDirective',
  'withDirectives',
  'defineComponent',
  'setTimeout',
  'clearTimeout',
  'setInterval',
  'clearInterval',
  'addEventListener',
  'removeEventListener',
  'querySelector',
  'querySelectorAll',
  'getElementById',
  'stringify',
  'hasOwnProperty'
]);

const HTTP_METHOD_PROPS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request']);
const FETCH_METHOD_PROPS = new Set(['fetchjson', 'fetchtext', 'fetchblob']);
const PRELOAD_CHUNK_ARRAY_RE =
  /^(?:\.?\/)?(?:assets|js|jse|chunks|static\/js|_app\/immutable\/(?:entry|chunks|nodes)|_next\/static\/chunks)\/[^"']+\.(js|mjs)$/i;
const OAZAPFTS_CT_MAP = Object.assign(Object.create(null), {
  json: 'application/json',
  form: 'application/x-www-form-urlencoded',
  multipart: 'multipart/form-data'
});

function unwrapOazapftsOptions(rawNode) {
  const n = unwrapExpr(rawNode);
  if (!n) return { obj: null, contentType: '' };
  if (n.type === 'ObjectExpression') return { obj: n, contentType: '' };
  if (n.type === 'CallExpression' && (n.arguments?.length || 0) >= 1) {
    const c = unwrapCallee(n.callee);
    const pName =
      c?.type === 'MemberExpression' && !c.computed
        ? (getPropertyKeyName(c.property) || '').toLowerCase()
        : c?.type === 'Identifier'
          ? c.name.toLowerCase()
          : '';
    const ct = OAZAPFTS_CT_MAP[pName];
    if (ct) {
      const inner = unwrapExpr(n.arguments[0]);
      if (inner?.type === 'ObjectExpression') {
        return { obj: inner, contentType: ct };
      }
    }
  }
  return { obj: null, contentType: '' };
}

function normalizeOpenApiBraces(rawUrl) {
  if (!rawUrl || !rawUrl.includes('{')) return rawUrl;
  const qIdx = rawUrl.indexOf('?');
  const pathPart = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  const qsPart = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
  const normPath = pathPart.replace(/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g, ':$1');
  return `${normPath}${qsPart}`;
}

function extractTrailingQueryObject(rawExpr) {
  let cur = unwrapExpr(rawExpr);
  if (!cur) return null;
  let wrapped = false;
  for (let depth = 0; depth < 3; depth++) {
    if (
      cur.type === 'NewExpression' &&
      cur.callee?.type === 'Identifier' &&
      cur.callee.name === 'URLSearchParams' &&
      cur.arguments?.length === 1
    ) {
      cur = unwrapExpr(cur.arguments[0]);
      wrapped = true;
      continue;
    }
    if (cur.type === 'CallExpression' && (cur.arguments?.length || 0) === 1) {
      cur = unwrapExpr(cur.arguments[0]);
      wrapped = true;
      continue;
    }
    break;
  }
  if (wrapped && cur?.type === 'ObjectExpression' && (cur.properties?.length || 0) > 0) {
    return cur;
  }
  return null;
}

const IGNORED_EXTERNAL_HOSTS =
  /^https?:\/\/(www\.)?(w3\.org|echarts\.apache\.org|github\.com|npmjs\.com|mozilla\.org|developer\.mozilla\.org|reactjs\.org|vuejs\.org|fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com|schema\.org)/i;

const ROUTER_ONLY_KEYS = new Set([
  'component',
  'components',
  'redirect',
  'children',
  'element',
  'errorElement',
  'lazy',
  'loader',
  'route',
  'routes',
  'caseSensitive'
]);

const REQUEST_SIGNAL_KEYS = new Set([
  'method',
  'data',
  'body',
  'payload',
  'params',
  'query',
  'headers',
  'baseURL',
  'baseUrl',
  'responseType',
  'timeout',
  'withCredentials'
]);

const BASE_URL_PROP_KEYS = new Set([
  'baseURL',
  'baseUrl',
  'apiBase',
  'apiBaseUrl',
  'apiBaseURL',
  'apiPrefix',
  'urlPrefix',
  'servicePrefix',
  'gatewayPrefix',
  'proxyPrefix',
  'pathPrefix'
]);

const AUTH_HEADER_NAMES = new Set([
  'authorization',
  'x-token',
  'x-access-token',
  'x-auth-token',
  'x-csrf-token',
  'x-xsrf-token',
  'csrf-token',
  'xsrf-token',
  'x-api-key',
  'api-key',
  'token'
]);

const KNOWN_HTTP_CALLEE_RE = /(?:^|_)(?:fetch|axios|http|https|request|req|api|client|service|ajax|send|callApi|doRequest|rpc)(?:$|_|\d)/i;
const BARE_URL_HTTP_CALLEE_RE = /^(?:\$fetch|ofetch|ky|request|axios|http|https|httpRequest|apiRequest|doRequest|sendRequest|fetchJson|fetchText|fetchBlob|apiFetch|service)$/i;
const RELATIVE_DOWNLOAD_PATH_RE = /^[a-zA-Z][a-zA-Z0-9_-]*(?:\/[a-zA-Z0-9_.:-]+)+$/;
const PREFIX_VAR_NAME_RE = /(?:api|base|gateway|proxy|service|prefix|backend|server|host)/i;
const ENDPOINT_VAR_NOISE_RE = /(?:list|get|query|detail|create|add|update|edit|delete|del|remove|save|submit|login|logout|search|upload|export|import|info|page)/i;

const PASS2C_WRITE_TOKENS = new Set([
  'create', 'add', 'new', 'insert', 'update', 'edit', 'modify', 'save',
  'delete', 'del', 'remove', 'rm', 'submit', 'approve', 'reject', 'set',
  'post', 'put', 'patch', 'start', 'stop', 'send', 'login', 'logout',
  'reset', 'revoke', 'cancel', 'refund', 'pay', 'bind', 'unbind', 'upload', 'import'
]);

function extractVueTemplatePermissionGates(source, filename, gateSource = 'repo') {
  const gates = [];
  const tplRegex = /<template\b[^>]*>([\s\S]*?)<\/template>/gi;
  const dirRegex = /\b(v-(?:hasPermi|hasPerm|permission|permissions|perm|perms|auth|hasRole|access))\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  const seen = new Set();
  let tm;
  while ((tm = tplRegex.exec(source)) !== null) {
    const tplBody = tm[1] || '';
    const tplStartOffset = tm.index;
    let dm;
    while ((dm = dirRegex.exec(tplBody)) !== null) {
      const callee = dm[1];
      const expr = (dm[2] ?? dm[3] ?? '').trim();
      if (!expr) continue;
      const line = source.slice(0, tplStartOffset + dm.index).split('\n').length;
      const literals = [];
      for (const m of expr.matchAll(/['"]([A-Za-z][A-Za-z0-9_.:/-]{1,95})['"]/g)) {
        literals.push(m[1]);
      }
      if (literals.length === 0 && /^[A-Za-z][A-Za-z0-9_.:/-]{1,95}$/.test(expr)) {
        literals.push(expr);
      }
      for (const code of literals) {
        const key = `${code}|${callee}|${line}`;
        if (seen.has(key)) continue;
        seen.add(key);
        gates.push({
          code,
          kind: 'directive',
          callee,
          evidence: { chunk: filename, source: gateSource, span: { line } }
        });
      }
    }
  }
  return gates;
}

function extractVueScripts(source) {
  const scripts = [];
  const regex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = regex.exec(source)) !== null) {
    const attrs = match[1] || '';
    const langMatch = attrs.match(/\blang=["'](tsx?|jsx?)["']/i);
    const ext = langMatch ? `.${langMatch[1].toLowerCase()}` : '.js';
    scripts.push({ code: match[2], ext });
  }
  return scripts;
}

export function parseGraphqlString(str) {
  if (!str || typeof str !== 'string') return null;
  const m = str.match(/\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(\(([^)]*)\))?/);
  if (!m) return null;
  const graphqlType = m[1];
  const operationName = m[2];
  const vars = {};
  if (m[4]) {
    for (const part of m[4].split(',')) {
      const vm = part.trim().match(/^\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_!\[\]]+)/);
      if (vm) {
        vars[vm[1]] = {
          type: vm[2].replace(/!/g, '').toLowerCase(),
          required: vm[2].endsWith('!')
        };
      }
    }
  }
  return { graphqlType, operationName, variables: vars, query: str.trim() };
}

function extractLeadingJsDoc(source, nodeStart) {
  if (typeof nodeStart !== 'number' || nodeStart <= 0) return '';
  const prefix = source.slice(Math.max(0, nodeStart - 600), nodeStart);
  const m = prefix.match(/\/\*\*((?:(?!\*\/)[\s\S])*)\*\/\s*$/);
  if (!m) return '';
  return m[1]
    .split('\n')
    .map((line) => line.replace(/^\s*\*\s?/, '').trim())
    .filter((line) => line && !line.startsWith('@'))
    .join(' ')
    .trim();
}

export function extractTsLiteralMembers(members = [], code = '') {
  const fields = {};
  for (const member of members || []) {
    if (member.type === 'TSPropertySignature') {
      const name = getPropertyKeyName(member.key);
      if (name) {
        const inner = tsTypeToSimple(member.typeAnnotation?.typeAnnotation, code);
        fields[name] = {
          type: inner.type,
          required: !member.optional,
          enum: inner.enum,
          description: code ? extractLeadingJsDoc(code, member.start) : undefined
        };
      }
    }
  }
  return fields;
}

export function getTsTypeName(node) {
  if (!node) return '';
  if (node.type === 'Identifier') return node.name || '';
  if (node.type === 'TSQualifiedName') {
    const left = getTsTypeName(node.left);
    const right = node.right?.name || '';
    return left && right ? `${left}.${right}` : right || left;
  }
  return '';
}

export function extractTsKeyUnion(node) {
  const keys = new Set();
  if (!node) return keys;
  if (node.type === 'TSParenthesizedType') return extractTsKeyUnion(node.typeAnnotation);
  if (node.type === 'TSLiteralType' && node.literal?.type === 'Literal' && typeof node.literal.value === 'string') {
    keys.add(node.literal.value);
    return keys;
  }
  if (node.type === 'TSUnionType') {
    for (const t of node.types || []) {
      for (const k of extractTsKeyUnion(t)) keys.add(k);
    }
  }
  return keys;
}

export function applyTsUtilityType(utilityName, typeArgs, resolveNodeFields) {
  if (!utilityName || !Array.isArray(typeArgs) || typeArgs.length === 0) return null;
  if (utilityName === 'Partial' || utilityName === 'Required' || utilityName === 'Readonly') {
    const base = resolveNodeFields(typeArgs[0]);
    if (!base) return null;
    if (utilityName === 'Readonly') return { ...base };
    const reqVal = utilityName === 'Required';
    const out = {};
    for (const [k, v] of Object.entries(base)) {
      out[k] = { ...v, required: reqVal };
    }
    return out;
  }
  if ((utilityName === 'Pick' || utilityName === 'Omit') && typeArgs.length >= 2) {
    const base = resolveNodeFields(typeArgs[0]);
    if (!base) return null;
    const keySet = extractTsKeyUnion(typeArgs[1]);
    if (keySet.size === 0) return utilityName === 'Omit' ? { ...base } : null;
    const out = {};
    for (const [k, v] of Object.entries(base)) {
      const keep = utilityName === 'Pick' ? keySet.has(k) : !keySet.has(k);
      if (keep) out[k] = { ...v };
    }
    return out;
  }
  return null;
}

export function tsTypeToSimple(node, code = '') {
  if (!node) return { type: 'unknown' };
  switch (node.type) {
    case 'TSParenthesizedType':
      return tsTypeToSimple(node.typeAnnotation, code);
    case 'TSStringKeyword':
      return { type: 'string' };
    case 'TSNumberKeyword':
      return { type: 'number' };
    case 'TSBooleanKeyword':
      return { type: 'boolean' };
    case 'TSNullKeyword':
    case 'TSUndefinedKeyword':
    case 'TSVoidKeyword':
      return { type: 'null' };
    case 'TSUnionType': {
      const nonNullish = (node.types || []).filter(
        (t) => t && t.type !== 'TSNullKeyword' && t.type !== 'TSUndefinedKeyword' && t.type !== 'TSVoidKeyword'
      );
      if (nonNullish.length === 0) return { type: 'unknown' };
      const literals = [];
      let allLiterals = true;
      for (const t of nonNullish) {
        if (t.type === 'TSLiteralType' && t.literal?.type === 'Literal') {
          literals.push(t.literal.value);
        } else {
          allLiterals = false;
        }
      }
      if (literals.length > 0 && allLiterals) return { type: typeof literals[0], enum: literals };
      if (nonNullish.length === 1) return tsTypeToSimple(nonNullish[0], code);
      const resolvedTypes = nonNullish.map((t) => tsTypeToSimple(t, code));
      const uniqueTypes = [...new Set(resolvedTypes.map((r) => r.type).filter((t) => t && t !== 'unknown'))];
      if (uniqueTypes.length === 1) return { type: uniqueTypes[0] };
      if (literals.length > 0) return { type: typeof literals[0], enum: literals };
      return { type: 'string' };
    }
    case 'TSArrayType':
      return { type: 'array' };
    case 'TSTypeLiteral':
      return { type: 'object', fields: extractTsLiteralMembers(node.members, code) };
    case 'TSTypeReference':
      return {
        type: 'ref',
        refName: getTsTypeName(node.typeName),
        typeArgs: node.typeArguments?.params || []
      };
    case 'TSIntersectionType':
      return { type: 'intersection', members: node.types || [] };
    default:
      return { type: 'unknown' };
  }
}

function emptyExtractionResult() {
  return {
    capabilities: [],
    unresolved: [],
    permissionGates: [],
    chunkImports: [],
    routes: [],
    baseUrls: [],
    prefixHints: [],
    authHints: {
      detectedHeaders: [],
      usesCredentials: false,
      detectedTokenKeys: []
    }
  };
}

export function isValidBasePrefix(str) {
  if (!str || typeof str !== 'string') return false;
  const s = str.trim();
  if (s.length < 2 || s.length > 160) return false;
  if (IGNORED_EXTERNAL_HOSTS.test(s)) return false;
  if (STATIC_ASSET_EXT_RE.test(s)) return false;
  if (/^https?:\/\//i.test(s)) return true;
  if (!s.startsWith('/') || s === '/' || s.startsWith('//')) return false;
  if (/^\/(_next|assets|static|node_modules)(\/|$)/i.test(s)) return false;
  return /^\/[a-zA-Z0-9_.-]+(?:\/[a-zA-Z0-9_.-]+){0,3}$/.test(s);
}

function joinPrefixAndPath(prefix, rawPath) {
  if (!prefix) return rawPath;
  const cleanPrefix = prefix.replace(/\/+$/, '');
  const cleanPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
  if (cleanPath === cleanPrefix || cleanPath.startsWith(`${cleanPrefix}/`) || cleanPath.startsWith(`${cleanPrefix}?`)) {
    return cleanPath;
  }
  return `${cleanPrefix}${cleanPath}`;
}

const UNSAFE_OBJ_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

function mergeFieldMaps(base = {}, incoming = {}) {
  const out = {};
  for (const [k, v] of Object.entries(base || {})) {
    if (!k || k.length > 64 || UNSAFE_OBJ_KEYS.has(k)) continue;
    out[k] = { ...v };
  }
  for (const [k, v] of Object.entries(incoming || {})) {
    if (!k || k.length > 64 || UNSAFE_OBJ_KEYS.has(k)) continue;
    const prev = Object.hasOwn(out, k) ? out[k] : {};
    out[k] = {
      type: v.type && v.type !== 'unknown' ? v.type : prev.type || 'string',
      required: Boolean(prev.required || v.required),
      description: v.description || prev.description || undefined,
      enum: v.enum || prev.enum || undefined,
      example: v.example !== undefined ? v.example : prev.example
    };
  }
  return out;
}

/**
 * Fast lightweight extraction of lazy chunk URLs / static & dynamic ES imports from an already-parsed AST.
 * Used by multi-chunk BFS loaders so each chunk is parsed once before cross-chunk module linking.
 */
export function extractChunkImportsFromProgram(program) {
  if (!program) return [];
  const imports = new Set(extractWebpackChunkMaps(program));
  walkAst(program, (node) => {
    if (node.type === 'ImportDeclaration' && node.source?.type === 'Literal' && typeof node.source.value === 'string') {
      if (/\.(js|mjs|cjs)(\?.*)?$/i.test(node.source.value)) {
        imports.add(node.source.value);
      }
    } else if (node.type === 'ImportExpression' && node.source?.type === 'Literal' && typeof node.source.value === 'string') {
      if (/\.(js|mjs|cjs)(\?.*)?$/i.test(node.source.value)) {
        imports.add(node.source.value);
      }
    } else if (node.type === 'ArrayExpression') {
      for (const el of node.elements || []) {
        if (el?.type === 'Literal' && typeof el.value === 'string' && PRELOAD_CHUNK_ARRAY_RE.test(el.value)) {
          imports.add(el.value);
        }
      }
    } else if (node.type === 'Literal' && typeof node.value === 'string') {
      const s = node.value;
      if (
        s.length > 8 &&
        s.length < 180 &&
        (/^(?:\.?\/)?(?:[a-zA-Z0-9_/-]+\.)?[0-9a-f]{6,12}\.async\.js$/i.test(s) ||
          /^(?:\.?\/)?(?:static\/js|js|chunks|assets)\/(?:async\/)?[a-zA-Z0-9_.-]+\.[0-9a-f]{6,16}\.js$/i.test(s))
      ) {
        imports.add(s);
      }
    }
  });
  return [...imports];
}

/**
 * Analyze a single JS/TS/JSX/TSX/Vue source or minified bundle string using oxc-parser.
 * Returns discovered API capability candidates, unresolved dynamic-prefix candidates,
 * lazy chunk imports, routes, baseURL/prefix hints, and non-secret static auth hints.
 */
export function extractFromCode(code, filename = 'bundle.js', options = {}) {
  const evidenceTag = options.evidenceTag || 'bundle';

  if (filename.endsWith('.vue')) {
    const scripts = extractVueScripts(code);
    const merged = emptyExtractionResult();
    const detectedHeaders = new Set();
    const detectedTokenKeys = new Set();
    const gateSource = options.gateSource || (evidenceTag === 'repo' ? 'repo' : 'static');
    merged.permissionGates.push(...extractVueTemplatePermissionGates(code, filename, gateSource));
    for (let i = 0; i < scripts.length; i++) {
      const sub = extractFromCode(scripts[i].code, `${filename}.script${i}${scripts[i].ext}`, {
        ...options,
        parsedProgram: undefined
      });
      merged.capabilities.push(...sub.capabilities);
      merged.unresolved.push(...sub.unresolved);
      merged.permissionGates.push(...(sub.permissionGates || []));
      merged.chunkImports.push(...sub.chunkImports);
      merged.routes.push(...sub.routes);
      merged.baseUrls.push(...sub.baseUrls);
      merged.prefixHints.push(...sub.prefixHints);
      for (const h of sub.authHints?.detectedHeaders || []) detectedHeaders.add(h);
      for (const k of sub.authHints?.detectedTokenKeys || []) detectedTokenKeys.add(k);
      if (sub.authHints?.usesCredentials) merged.authHints.usesCredentials = true;
    }
    merged.authHints.detectedHeaders = [...detectedHeaders];
    merged.authHints.detectedTokenKeys = [...detectedTokenKeys];
    return merged;
  }

  let program = options.parsedProgram || null;
  if (!program) {
    try {
      const parsed = parseSync(filename, code, { sourceType: 'unambiguous' });
      program = parsed.program;
    } catch {
      return emptyExtractionResult();
    }
  }
  if (!program) return emptyExtractionResult();

  // Pass 1: Build lightweight intra-file constant / enum / TS interface / client / auth tables
  const stringConsts = new Map();
  const collidingStringConsts = new Set();
  const scopeStringConsts = new Map(); // fnNode | 'program' -> Map<name, string>
  const dynamicStringConsts = new Map(); // name -> { value, leadingDynamic }
  const scopeDynamicStringConsts = new Map(); // fnNode | 'program' -> Map<name, { value, leadingDynamic }>
  const objectConsts = new Map(); // name -> Map<prop, string>
  const scopeObjectConsts = new Map(); // fnNode | 'program' -> Map<name, Map<prop, string>>
  const importedObjectNames = new Set();
  const tsInterfaceDefs = new Map(); // InterfaceName -> { fields, extendsNames: string[] }
  const tsTypeAliasNodes = new Map(); // TypeName -> TS type AST node
  const tsResolvedFieldsCache = new Map(); // TypeName -> fieldMap | null
  const fnParamNamesCache = new WeakMap(); // fnNode -> Set<string>
  const baseUrls = new Set();
  const prefixHints = [];
  const scopeClientBaseUrls = new Map(); // scopeKey -> Map<varName, { prefix, dynamic }>
  const recordScopedClientBaseUrl = (scopeKey, varName, info) => {
    const key = scopeKey || 'program';
    if (!scopeClientBaseUrls.has(key)) scopeClientBaseUrls.set(key, new Map());
    scopeClientBaseUrls.get(key).set(varName, info);
  };
  const wrapperPrefixes = new Map(); // fnName -> { prefix, dynamic, paramKey, defaultMethod, wrapperNode }
  const wrapperFnNodes = new WeakSet();
  const chunkImports = new Set();
  const routes = new Set();
  const gqlStrings = new Map(); // varName -> parsed GraphQL info
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const usedStringConsts = new Set();

  // Seed cross-file imported bindings when supplied by module-linker
  const extBindings = options.externalBindings || null;
  if (extBindings) {
    if (extBindings.stringConsts) {
      if (!scopeStringConsts.has('program')) scopeStringConsts.set('program', new Map());
      for (const [k, v] of extBindings.stringConsts.entries()) {
        scopeStringConsts.get('program').set(k, v);
        stringConsts.set(k, v);
      }
    }
    if (extBindings.objectConsts) {
      if (!scopeObjectConsts.has('program')) scopeObjectConsts.set('program', new Map());
      for (const [k, propMap] of extBindings.objectConsts.entries()) {
        scopeObjectConsts.get('program').set(k, propMap);
        objectConsts.set(k, propMap);
        importedObjectNames.add(k);
      }
    }
    if (extBindings.clientBaseUrls) {
      for (const [k, v] of extBindings.clientBaseUrls.entries()) {
        recordScopedClientBaseUrl('program', k, { ...v });
      }
    }
    if (extBindings.tsResolvedFields) {
      for (const [k, fields] of extBindings.tsResolvedFields.entries()) {
        tsResolvedFieldsCache.set(k, fields);
      }
    }
    if (extBindings.gqlStrings) {
      for (const [k, gqlInfo] of extBindings.gqlStrings.entries()) {
        gqlStrings.set(k, gqlInfo);
      }
    }
  }
  const externalCallSiteArgs = extBindings?.callSiteArgs || null; // Map<FunctionASTNode, Array<{ fields, nested }>>
  const usedObjectConstKeys = new Set();
  const fnCallSiteArgFields = new Map(); // memberMethodName -> Array<fieldMap>

  const capabilities = [];
  const unresolved = [];
  const permissionGates = [];
  let cachedLineOffsets = null;
  const lineOffsets = () => {
    if (!cachedLineOffsets) cachedLineOffsets = buildLineOffsets(code);
    return cachedLineOffsets;
  };
  const objectConstNodes = new Map(); // name -> ObjectExpression AST node (for permission constant table spans)

  function addPrefixHint(hint) {
    if (!hint?.prefix) return;
    const key = `${hint.prefix}|${Boolean(hint.dynamic)}|${hint.wrapperName || ''}`;
    if (!prefixHints.some((h) => `${h.prefix}|${Boolean(h.dynamic)}|${h.wrapperName || ''}` === key)) {
      prefixHints.push(hint);
    }
  }

  function collectParamNames(pat, out) {
    if (!pat || typeof pat !== 'object') return;
    if (pat.type === 'Identifier' && pat.name) {
      out.add(pat.name);
    } else if (pat.type === 'AssignmentPattern') {
      collectParamNames(pat.left, out);
    } else if (pat.type === 'RestElement') {
      collectParamNames(pat.argument, out);
    } else if (pat.type === 'ArrayPattern') {
      for (const el of pat.elements || []) collectParamNames(el, out);
    } else if (pat.type === 'ObjectPattern') {
      for (const prop of pat.properties || []) {
        if (prop.type === 'RestElement') collectParamNames(prop.argument, out);
        else if (prop.type === 'Property') collectParamNames(prop.value, out);
      }
    }
  }

  function getFnParamNames(fnNode) {
    if (!fnNode) return new Set();
    if (fnParamNamesCache.has(fnNode)) return fnParamNamesCache.get(fnNode);
    const names = new Set();
    for (const p of fnNode.params || []) {
      collectParamNames(p, names);
    }
    fnParamNamesCache.set(fnNode, names);
    return names;
  }

  const scopeDeclaredVars = new Map(); // scopeKey -> Set<varName> (all local vars declared in scope, for lexical shadowing)

  function recordDeclaredVar(scopeKey, name) {
    if (!scopeKey || !name) return;
    if (!scopeDeclaredVars.has(scopeKey)) scopeDeclaredVars.set(scopeKey, new Set());
    scopeDeclaredVars.get(scopeKey).add(name);
  }

  function recordDeclaredPattern(scopeKey, pat) {
    if (!pat) return;
    if (pat.type === 'Identifier') {
      recordDeclaredVar(scopeKey, pat.name);
    } else if (pat.type === 'AssignmentPattern') {
      recordDeclaredPattern(scopeKey, pat.left);
    } else if (pat.type === 'RestElement') {
      recordDeclaredPattern(scopeKey, pat.argument);
    } else if (pat.type === 'ObjectPattern') {
      for (const prop of pat.properties || []) {
        recordDeclaredPattern(scopeKey, prop.type === 'RestElement' ? prop.argument : prop.value);
      }
    } else if (pat.type === 'ArrayPattern') {
      for (const el of pat.elements || []) {
        recordDeclaredPattern(scopeKey, el);
      }
    }
  }

  function recordScopedStringConst(scopeKey, name, val) {
    if (!scopeStringConsts.has(scopeKey)) scopeStringConsts.set(scopeKey, new Map());
    scopeStringConsts.get(scopeKey).set(name, val);
    // Never leak short 1-2 char minified function-local variables into the global fallback map!
    if (scopeKey !== 'program' && name.length <= 2) return;
    if (stringConsts.has(name) && stringConsts.get(name) !== val) {
      collidingStringConsts.add(name);
      stringConsts.delete(name);
    } else if (!collidingStringConsts.has(name)) {
      stringConsts.set(name, val);
    }
  }

  function recordScopedDynamicConst(scopeKey, name, val) {
    if (!scopeDynamicStringConsts.has(scopeKey)) scopeDynamicStringConsts.set(scopeKey, new Map());
    scopeDynamicStringConsts.get(scopeKey).set(name, val);
    // Function-local dynamic URL templates MUST stay strictly lexically scoped (never leak across sibling functions!)
    if (scopeKey !== 'program') return;
    if (dynamicStringConsts.has(name) && dynamicStringConsts.get(name)?.value !== val?.value) {
      collidingStringConsts.add(name);
      dynamicStringConsts.delete(name);
    } else if (!collidingStringConsts.has(name)) {
      dynamicStringConsts.set(name, val);
    }
  }

  function evalStringExprDetailed(
    rawNode,
    depth = 0,
    paramCounter = { n: 0 },
    fnParams = new Set(),
    trackUsage = true,
    fnStack = []
  ) {
    const node = unwrapExpr(rawNode);
    if (!node || depth > 8) return null;
    if (node.type === 'Literal' && typeof node.value === 'string') {
      return { value: node.value, leadingDynamic: false };
    }
    if (node.type === 'Identifier') {
      let shadowedByParam = false;
      for (let i = fnStack.length - 1; i >= 0; i--) {
        const fn = fnStack[i];
        const localStr = scopeStringConsts.get(fn)?.get(node.name);
        if (localStr !== undefined) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { value: localStr, leadingDynamic: false };
        }
        const localDyn = scopeDynamicStringConsts.get(fn)?.get(node.name);
        if (localDyn !== undefined) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { ...localDyn };
        }
        if (getFnParamNames(fn).has(node.name) || scopeDeclaredVars.get(fn)?.has(node.name)) {
          shadowedByParam = true;
          break;
        }
      }
      if (!shadowedByParam && !fnParams.has(node.name)) {
        const progStr = scopeStringConsts.get('program')?.get(node.name);
        if (progStr !== undefined) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { value: progStr, leadingDynamic: false };
        }
        const progDyn = scopeDynamicStringConsts.get('program')?.get(node.name);
        if (progDyn !== undefined) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { ...progDyn };
        }
        if (!collidingStringConsts.has(node.name) && stringConsts.has(node.name)) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { value: stringConsts.get(node.name), leadingDynamic: false };
        }
        if (!collidingStringConsts.has(node.name) && dynamicStringConsts.has(node.name)) {
          if (trackUsage) usedStringConsts.add(node.name);
          return { ...dynamicStringConsts.get(node.name) };
        }
      }
      const name = node.name !== 'id' && /^[a-z]{1,2}$/.test(node.name) ? `param${paramCounter.n++}` : node.name;
      return { value: `:${name}`, leadingDynamic: true };
    }
    if (node.type === 'MemberExpression' && !node.computed) {
      const propName = getPropertyKeyName(node.property);
      const innerObj = unwrapExpr(node.object);
      // new URL('/api/v1/orders', origin).href / .pathname
      if (
        innerObj?.type === 'NewExpression' &&
        (propName === 'href' || propName === 'pathname')
      ) {
        const urlInner = evalStringExprDetailed(innerObj, depth + 1, paramCounter, fnParams, trackUsage, fnStack);
        if (urlInner) return urlInner;
      }
      const objName = node.object?.type === 'Identifier' ? node.object.name : null;
      if (objName && propName) {
        let shadowedObj = false;
        for (let i = fnStack.length - 1; i >= 0; i--) {
          const fn = fnStack[i];
          const localObj = scopeObjectConsts.get(fn)?.get(objName);
          if (localObj?.has(propName)) {
            if (trackUsage) usedObjectConstKeys.add(`${objName}.${propName}`);
            return { value: localObj.get(propName), leadingDynamic: false };
          }
          if (getFnParamNames(fn).has(objName) || scopeDeclaredVars.get(fn)?.has(objName)) {
            shadowedObj = true;
            break;
          }
        }
        if (!shadowedObj && !fnParams.has(objName)) {
          const progObj = scopeObjectConsts.get('program')?.get(objName);
          const val = progObj?.get(propName) ?? objectConsts.get(objName)?.get(propName);
          if (typeof val === 'string') {
            if (trackUsage) usedObjectConstKeys.add(`${objName}.${propName}`);
            return { value: val, leadingDynamic: false };
          }
        }
      }
      if (propName && propName.length > 1) return { value: `:${propName}`, leadingDynamic: true };
      return { value: `:param${paramCounter.n++}`, leadingDynamic: true };
    }
    if (node.type === 'NewExpression') {
      const ctor = unwrapCallee(node.callee);
      const isUrlCtor =
        (ctor?.type === 'Identifier' && ctor.name === 'URL') ||
        (ctor?.type === 'MemberExpression' && !ctor.computed && getPropertyKeyName(ctor.property) === 'URL');
      if (isUrlCtor && node.arguments?.length > 0) {
        const pathArg = evalStringExprDetailed(node.arguments[0], depth + 1, paramCounter, fnParams, trackUsage, fnStack);
        if (!pathArg || !pathArg.value) return null;
        if (node.arguments.length >= 2 && !/^https?:\/\//i.test(pathArg.value)) {
          const baseArg = evalStringExprDetailed(node.arguments[1], depth + 1, paramCounter, fnParams, trackUsage, fnStack);
          if (baseArg && !baseArg.leadingDynamic && /^https?:\/\//i.test(baseArg.value)) {
            const cleanOrigin = baseArg.value.replace(/\/+$/, '');
            const cleanPath = pathArg.value.startsWith('/') ? pathArg.value : `/${pathArg.value}`;
            return { value: `${cleanOrigin}${cleanPath}`, leadingDynamic: false };
          }
        }
        return pathArg;
      }
      return null;
    }
    if (node.type === 'CallExpression') {
      const c = unwrapCallee(node.callee);
      const cName = c?.type === 'Identifier' ? c.name : '';
      if (
        (cName === 'encodeURIComponent' || cName === 'encodeURI' || cName === 'String' || cName === 'Number') &&
        node.arguments?.length > 0
      ) {
        const inner = evalStringExprDetailed(node.arguments[0], depth + 1, paramCounter, fnParams, trackUsage, fnStack);
        if (inner) return inner;
        return { value: `:param${paramCounter.n++}`, leadingDynamic: true };
      }
      // new URL(...).toString() or expr.toString()
      if (c?.type === 'MemberExpression' && !c.computed && getPropertyKeyName(c.property) === 'toString') {
        const targetObj = unwrapExpr(c.object);
        if (targetObj?.type === 'NewExpression') {
          return evalStringExprDetailed(targetObj, depth + 1, paramCounter, fnParams, trackUsage, fnStack);
        }
      }
      // [API_BASE, "jobs", id, "cancel"].join("/")
      if (c?.type === 'MemberExpression' && !c.computed && getPropertyKeyName(c.property) === 'join') {
        const arrNode = unwrapExpr(c.object);
        const sep = node.arguments?.length > 0 ? getStaticString(node.arguments[0]) : ',';
        if (arrNode?.type === 'ArrayExpression' && (sep === '/' || sep === '') && (arrNode.elements?.length || 0) >= 2) {
          const segs = [];
          let leadingDynamic = false;
          for (let i = 0; i < arrNode.elements.length; i++) {
            const ev = evalStringExprDetailed(arrNode.elements[i], depth + 1, paramCounter, fnParams, trackUsage, fnStack);
            if (!ev) return null;
            if (i === 0 && ev.leadingDynamic) leadingDynamic = true;
            segs.push(ev.value);
          }
          if (sep === '') {
            return { value: segs.join(''), leadingDynamic };
          }
          const joined = segs
            .map((s, idx) => {
              if (idx === 0) return s.replace(/\/+$/, '');
              return s.replace(/^\/+/, '').replace(/\/+$/, '');
            })
            .filter((s, idx) => idx === 0 || s.length > 0)
            .join('/');
          return { value: joined || '/', leadingDynamic };
        }
      }
      // 1-arg string helper wrapping a known function parameter (e.g. parseStrEmpty(userId), sanitizeId(invoiceId))
      if (node.arguments?.length === 1) {
        const arg0 = unwrapExpr(node.arguments[0]);
        if (arg0?.type === 'Identifier' && fnParams.has(arg0.name) && arg0.name.length >= 2) {
          return { value: `:${arg0.name}`, leadingDynamic: true };
        }
      }
      return null;
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = evalStringExprDetailed(node.left, depth + 1, paramCounter, fnParams, trackUsage, fnStack);
      const right = evalStringExprDetailed(node.right, depth + 1, paramCounter, fnParams, trackUsage, fnStack);
      if (left !== null && right !== null) {
        const leadingDynamic =
          left.leadingDynamic || ((left.value === '' || left.value === '/') && right.leadingDynamic);
        return { value: `${left.value}${right.value}`, leadingDynamic };
      }
      // Mirror TemplateLiteral fallback: if one side is a concrete URL prefix/tail and the other is an opaque dynamic call, emit :paramN
      if (left !== null && right === null && left.value.includes('/')) {
        return { value: `${left.value}:param${paramCounter.n++}`, leadingDynamic: left.leadingDynamic };
      }
      if (left === null && right !== null && right.value.startsWith('/')) {
        return { value: `:param${paramCounter.n++}${right.value}`, leadingDynamic: true };
      }
      return null;
    }
    if (node.type === 'TemplateLiteral') {
      let acc = '';
      let leadingDynamic = false;
      let inlineQueryParams = null;
      const q0 = node.quasis[0]?.value?.cooked ?? node.quasis[0]?.value?.raw ?? '';
      for (let i = 0; i < node.quasis.length; i++) {
        acc += node.quasis[i].value?.cooked ?? node.quasis[i].value?.raw ?? '';
        if (i < node.expressions.length) {
          const expr = unwrapExpr(node.expressions[i]);
          // Recognize trailing query-string serializer in template literals:
          // e.g. `/activities${a(o({ albumId: e, assetId: t }))}` or `/users${qs({ page })}`
          const isTrailingExpr =
            i === node.expressions.length - 1 &&
            (node.quasis[i + 1]?.value?.cooked ?? node.quasis[i + 1]?.value?.raw ?? '') === '';
          if (
            isTrailingExpr &&
            !acc.endsWith('/') &&
            (/^\/[a-zA-Z0-9_-]/.test(acc) || /^https?:\/\/[^/]+\/[a-zA-Z0-9_-]/.test(acc))
          ) {
            const qsObj = extractTrailingQueryObject(expr);
            if (qsObj) {
              const extractedQs = extractObjectFields(qsObj);
              if (Object.keys(extractedQs).length > 0) {
                inlineQueryParams = extractedQs;
                continue;
              }
            }
          }
          const evaled = evalStringExprDetailed(expr, depth + 1, paramCounter, fnParams, trackUsage, fnStack);
          if (evaled) {
            if (i === 0 && (q0 === '' || q0 === '/') && evaled.leadingDynamic) {
              leadingDynamic = true;
            }
            acc += evaled.value;
          } else {
            if (i === 0 && (q0 === '' || q0 === '/')) leadingDynamic = true;
            acc += `:param${paramCounter.n++}`;
          }
        }
      }
      return inlineQueryParams ? { value: acc, leadingDynamic, inlineQueryParams } : { value: acc, leadingDynamic };
    }
    return null;
  }

  function evalStringExpr(rawNode, depth = 0, paramCounter = { n: 0 }, fnParams = new Set(), fnStack = []) {
    return evalStringExprDetailed(rawNode, depth, paramCounter, fnParams, true, fnStack)?.value ?? null;
  }

  function looksLikeApiUrl(str) {
    if (!str || typeof str !== 'string') return false;
    const s = str.trim();
    if (s.length < 2 || s.length > 260) return false;
    if (IGNORED_EXTERNAL_HOSTS.test(s)) return false;
    if (/^https?:\/\//i.test(s)) {
      const noQs = s.split('?')[0];
      if (STATIC_ASSET_EXT_RE.test(noQs)) return false;
      const pathOnly = noQs.replace(/^https?:\/\/[^/]+/i, '');
      if (!pathOnly || pathOnly === '/') return false;
      if (/\/(api|graphql|gql|trpc|rpc|rest|gateway|v\d+|auth|admin|system|orders?|users?|customers?|inventory)\b/i.test(pathOnly)) {
        return true;
      }
      const segs = pathOnly.split('/').filter(Boolean);
      return segs.length >= 2 && /^\/[a-zA-Z0-9_.:/-]+$/.test(pathOnly) && /[a-zA-Z]/.test(pathOnly);
    }
    if (!s.startsWith('/')) return false;
    if (STATIC_ASSET_EXT_RE.test(s.split('?')[0])) return false;
    return /^\/[a-zA-Z0-9_.:/-]+(\?.*)?$/.test(s) && /[a-zA-Z]/.test(s);
  }

  function looksLikeDynamicApiUrl(str) {
    if (!str || typeof str !== 'string') return false;
    const s = str.trim();
    if (s.length < 4 || s.length > 260) return false;
    const m = s.match(/^(\/?[a-zA-Z0-9_.-]*:[a-zA-Z_][a-zA-Z0-9_]*[a-zA-Z0-9_.-]*)(\/[a-zA-Z0-9_.:/-]+(?:\?.*)?)$/);
    if (!m) return false;
    const prefixPart = m[1];
    const tail = m[2];
    if (!looksLikeApiUrl(tail)) return false;
    // Avoid non-HTTP zip/map .get(dir + '/Workbook') false positives:
    // accept multi-segment tails, query-bearing tails, known API prefixes, OR explicit *-proxy / *-gateway / *-api dynamic prefixes (e.g. `/${systemKey}-proxy/acf-ql`).
    const tailSegs = tail.split('?')[0].split('/').filter(Boolean);
    const hasApiProxyPrefix = /-(?:proxy|api|gateway|service|rpc)$/i.test(prefixPart);
    return tailSegs.length >= 2 || tail.includes('?') || KNOWN_API_PREFIX_RE.test(tail) || (hasApiProxyPrefix && tailSegs.length >= 1);
  }

  function extractObjectFields(objNode, localObjects = null, fnSchemas = null, depth = 0) {
    let fields = {};
    if (!objNode || objNode.type !== 'ObjectExpression' || depth > 3) return fields;
    for (const prop of objNode.properties || []) {
      if (prop.type === 'SpreadElement') {
        const arg = unwrapExpr(prop.argument);
        if (arg?.type === 'Identifier') {
          if (localObjects?.has(arg.name)) {
            fields = mergeFieldMaps(fields, localObjects.get(arg.name));
          } else if (fnSchemas?.[arg.name]?.kind === 'object') {
            fields = mergeFieldMaps(fields, fnSchemas[arg.name].fields);
          }
        } else if (arg?.type === 'ObjectExpression') {
          fields = mergeFieldMaps(fields, extractObjectFields(arg, localObjects, fnSchemas, depth + 1));
        }
        continue;
      }
      if (prop.type !== 'Property') continue;
      if (prop.computed && prop.key?.type !== 'Literal') continue;
      const key = getPropertyKeyName(prop.key);
      if (!key || key.length > 64 || UNSAFE_OBJ_KEYS.has(key)) continue;
      const valNode = unwrapExpr(prop.value);
      let type = 'string';
      let required = false;
      let enumVals;
      let description;
      let example;
      if (valNode?.type === 'Literal') {
        type = valNode.value === null ? 'string' : typeof valNode.value;
        example = valNode.value;
      } else if (valNode?.type === 'ArrayExpression') {
        type = 'array';
      } else if (valNode?.type === 'ObjectExpression') {
        type = 'object';
      } else if (valNode?.type === 'Identifier' && fnSchemas?.[valNode.name]?.kind === 'scalar') {
        const meta = fnSchemas[valNode.name].meta || {};
        type = meta.type || 'string';
        required = Boolean(meta.required);
        enumVals = meta.enum;
        description = meta.description;
      }
      fields[key] = { type, required, enum: enumVals, description, example };
    }
    return fields;
  }

  // Pass 0: Extract Webpack 4/5 runtime chunk hash maps (skip if caller already ran chunk discovery!)
  if (!options.skipChunkDiscovery) {
    for (const wpChunk of extractWebpackChunkMaps(program)) {
      chunkImports.add(wpChunk);
    }
  }

  const composedVarNodes = [];
  const clientCreateNodes = [];

  // Pass 1 walk: constants, enums, TS interfaces/type aliases, lazy chunks, baseURLs, static auth hints
  walkAst(program, (node, ctx) => {
    const scopeKey = ctx.fnStack?.[ctx.fnStack.length - 1] || 'program';
    if (node.type === 'FunctionDeclaration' && node.id?.name) {
      const defScopeKey = ctx.fnStack?.[ctx.fnStack.length - 2] || 'program';
      recordDeclaredVar(defScopeKey, node.id.name);
    } else if (node.type === 'FunctionExpression' && node.id?.name) {
      recordDeclaredVar(node, node.id.name);
    } else if (node.type === 'VariableDeclarator' && node.id) {
      recordDeclaredPattern(scopeKey, node.id);
    }
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const name = node.id.name;
      const init = unwrapExpr(node.init);
      const isShortMinified = name.length <= 2;
      const shouldStoreStr = (val) =>
        !isShortMinified || val.startsWith('/') || /^https?:\/\//i.test(val) || /^(GET|POST|PUT|PATCH|DELETE)$/i.test(val);

      if (init?.type === 'Literal' && typeof init.value === 'string') {
        const val = init.value;
        if (shouldStoreStr(val)) recordScopedStringConst(scopeKey, name, val);
        const gql = parseGraphqlString(val);
        if (gql) gqlStrings.set(name, gql);
        if (
          isValidBasePrefix(val) &&
          ((PREFIX_VAR_NAME_RE.test(name) && !ENDPOINT_VAR_NOISE_RE.test(name)) ||
            /^\/(?:api|gateway|rest|rpc)(?:\/v\d+)?$/i.test(val) ||
            /^\/[a-zA-Z0-9_-]+\/gateway(?:\/v\d+)?$/i.test(val))
        ) {
          baseUrls.add(val);
          addPrefixHint({ prefix: val, dynamic: false, source: `const:${name}` });
        }
      } else if (init?.type === 'TemplateLiteral' && init.expressions.length === 0) {
        const val = init.quasis[0]?.value?.cooked ?? '';
        if (shouldStoreStr(val)) recordScopedStringConst(scopeKey, name, val);
        const gql = parseGraphqlString(val);
        if (gql) gqlStrings.set(name, gql);
        if (isValidBasePrefix(val) && PREFIX_VAR_NAME_RE.test(name) && !ENDPOINT_VAR_NOISE_RE.test(name)) {
          baseUrls.add(val);
          addPrefixHint({ prefix: val, dynamic: false, source: `const:${name}` });
        }
      } else if (init?.type === 'BinaryExpression' && init.operator === '+') {
        composedVarNodes.push({ name, init, scopeKey, fnStack: ctx.fnStack ? [...ctx.fnStack] : [] });
      } else if (init?.type === 'TemplateLiteral' && init.expressions.length > 0) {
        composedVarNodes.push({ name, init, scopeKey, fnStack: ctx.fnStack ? [...ctx.fnStack] : [] });
      } else if (init?.type === 'CallExpression' || init?.type === 'NewExpression') {
        clientCreateNodes.push({ name, init, scopeKey });
      } else if (init?.type === 'ObjectExpression') {
        const map = new Map();
        const nodeMap = new Map();
        for (const prop of init.properties || []) {
          if (prop.type !== 'Property') continue;
          const k = getPropertyKeyName(prop.key);
          if (!k) continue;
          const sval = getStaticString(prop.value);
          if (sval !== null) {
            map.set(k, sval);
            nodeMap.set(k, prop);
          }
        }
        if (map.size > 0) {
          if (!scopeObjectConsts.has(scopeKey)) scopeObjectConsts.set(scopeKey, new Map());
          scopeObjectConsts.get(scopeKey).set(name, map);
          objectConsts.set(name, map);
          objectConstNodes.set(name, nodeMap);
        }
      }
    }

    // Apollo / Relay / Urql gql`query Foo($id: ID!) { ... }` tagged templates
    if (
      node.type === 'TaggedTemplateExpression' &&
      ((node.tag?.type === 'Identifier' && /^(gql|graphql)$/i.test(node.tag.name)) ||
        (node.tag?.type === 'MemberExpression' && /^(gql|graphql)$/i.test(getPropertyKeyName(node.tag.property) || '')))
    ) {
      const rawGql = (node.quasi?.quasis || []).map((q) => q.value?.cooked ?? q.value?.raw ?? '').join('');
      const parsedGql = parseGraphqlString(rawGql);
      if (parsedGql) {
        capabilities.push({
          method: 'POST',
          url: '/graphql',
          symbolName: parsedGql.operationName,
          operationName: parsedGql.operationName,
          graphqlType: parsedGql.graphqlType,
          graphqlQuery: parsedGql.query,
          queryParams: {},
          bodyParams: parsedGql.variables,
          evidence: [evidenceTag],
          extractionKind: 'graphql-tag',
          methodExplicit: true,
          schemaSources: ['graphql'],
          sourceFile: filename
        });
      }
    }

    // Compiled TypeScript enum assignment + defaults.baseURL + auth header assignments
    if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberExpression') {
      const propName = getPropertyKeyName(node.left.property);
      const propLower = propName ? propName.toLowerCase() : '';
      if (propName && BASE_URL_PROP_KEYS.has(propName)) {
        const sval = getStaticString(node.right);
        if (sval && isValidBasePrefix(sval)) {
          baseUrls.add(sval);
          addPrefixHint({ prefix: sval, dynamic: false, source: `assign:${propName}` });
        }
      }
      if (propLower && AUTH_HEADER_NAMES.has(propLower)) {
        detectedHeaders.add(propLower);
      }
      if (node.left.computed && node.left.property?.type === 'Literal' && typeof node.left.property.value === 'string') {
        const hLower = node.left.property.value.toLowerCase();
        if (AUTH_HEADER_NAMES.has(hLower)) detectedHeaders.add(hLower);
      }
      if (
        node.left.object?.type === 'Identifier' &&
        node.right?.type === 'Literal' &&
        typeof node.right.value === 'string' &&
        propName
      ) {
        const objName = node.left.object.name;
        if (!objectConsts.has(objName)) objectConsts.set(objName, new Map());
        if (!objectConstNodes.has(objName)) objectConstNodes.set(objName, new Map());
        objectConsts.get(objName).set(propName, node.right.value);
        objectConstNodes.get(objName).set(propName, node);
      }
    }

    // TypeScript Enum declaration (in --repo mode)
    if (node.type === 'TSEnumDeclaration' && node.id?.name) {
      const map = new Map();
      const nodeMap = new Map();
      for (const member of node.members || []) {
        const k = getPropertyKeyName(member.id);
        if (k && member.initializer?.type === 'Literal' && typeof member.initializer.value === 'string') {
          map.set(k, member.initializer.value);
          nodeMap.set(k, member);
        }
      }
      if (map.size > 0) {
        objectConsts.set(node.id.name, map);
        objectConstNodes.set(node.id.name, nodeMap);
      }
    }

    // TypeScript Interface declarations (including `extends Base` heritage)
    if (node.type === 'TSInterfaceDeclaration' && node.id?.name) {
      const fields = extractTsLiteralMembers(node.body?.body || [], code);
      const extendsNames = [];
      for (const h of node.extends || []) {
        const baseName = h?.expression?.type === 'Identifier' ? h.expression.name : getTsTypeName(h?.expression);
        if (baseName) extendsNames.push(baseName);
      }
      tsInterfaceDefs.set(node.id.name, { fields, extendsNames });
    }

    // TypeScript Type Alias declarations (`type Foo = { ... }` / `type Bar = Base & { ... }`)
    if (node.type === 'TSTypeAliasDeclaration' && node.id?.name && node.typeAnnotation) {
      tsTypeAliasNodes.set(node.id.name, node.typeAnnotation);
    }

    // TypeScript Namespace / Module declarations (`declare namespace API { type LoginParams = ... }`)
    if (node.type === 'TSModuleDeclaration' && node.id?.type === 'Identifier' && node.body?.type === 'TSModuleBlock') {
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
            tsInterfaceDefs.set(`${nsPrefix}.${inner.id.name}`, { fields, extendsNames });
          } else if (inner.type === 'TSTypeAliasDeclaration' && inner.id?.name && inner.typeAnnotation) {
            tsTypeAliasNodes.set(`${nsPrefix}.${inner.id.name}`, inner.typeAnnotation);
          } else if (inner.type === 'TSModuleDeclaration' && inner.id?.type === 'Identifier' && inner.body?.type === 'TSModuleBlock') {
            indexNamespaceBlock(`${nsPrefix}.${inner.id.name}`, inner.body.body);
          }
        }
      };
      indexNamespaceBlock(node.id.name, node.body.body);
    }

    // Static ES import
    if (node.type === 'ImportDeclaration' && node.source?.type === 'Literal' && typeof node.source.value === 'string') {
      if (/\.(js|mjs|cjs)(\?.*)?$/i.test(node.source.value)) {
        chunkImports.add(node.source.value);
      }
    }

    // Dynamic import("./orders-chunk-v1.js")
    if (node.type === 'ImportExpression' && node.source?.type === 'Literal' && typeof node.source.value === 'string') {
      if (/\.(js|mjs|cjs)(\?.*)?$/i.test(node.source.value)) {
        chunkImports.add(node.source.value);
      }
    }

    // Vite __vite__mapDeps / SvelteKit / Next.js preload arrays
    if (node.type === 'ArrayExpression') {
      for (const el of node.elements || []) {
        if (el?.type === 'Literal' && typeof el.value === 'string' && PRELOAD_CHUNK_ARRAY_RE.test(el.value)) {
          chunkImports.add(el.value);
        }
      }
    }

    // Webpack 5 / Umi / Rspack / Rsbuild async chunk manifest literals
    if (node.type === 'Literal' && typeof node.value === 'string') {
      const s = node.value;
      if (
        s.length > 8 &&
        s.length < 180 &&
        (/^(?:\.?\/)?(?:[a-zA-Z0-9_/-]+\.)?[0-9a-f]{6,12}\.async\.js$/i.test(s) ||
          /^(?:\.?\/)?(?:static\/js|js|chunks|assets)\/(?:async\/)?[a-zA-Z0-9_.-]+\.[0-9a-f]{6,16}\.js$/i.test(s))
      ) {
        chunkImports.add(s);
      }
    }

    // Properties: baseURL/prefix detection, routes, static auth hints
    if (node.type === 'Property') {
      const k = getPropertyKeyName(node.key);
      const kLower = k ? k.toLowerCase() : '';
      const sval = getStaticString(node.value);
      if (k && BASE_URL_PROP_KEYS.has(k) && sval && isValidBasePrefix(sval)) {
        baseUrls.add(sval);
        addPrefixHint({ prefix: sval, dynamic: false, source: `prop:${k}` });
      }
      if (k === 'path' && sval && sval.startsWith('/') && sval.length <= 80 && !sval.includes(' ')) {
        routes.add(sval);
      }
      if (kLower && AUTH_HEADER_NAMES.has(kLower)) {
        detectedHeaders.add(kLower);
      }
      if ((k === 'withCredentials' && node.value?.type === 'Literal' && node.value.value === true) ||
          (k === 'credentials' && sval === 'include')) {
        usesCredentials = true;
      }
    }

    // Static auth hints from localStorage.getItem / sessionStorage.getItem / Cookies.get / setRequestHeader
    if (node.type === 'CallExpression' && node.callee?.type === 'MemberExpression' && !node.callee.computed) {
      const propName = getPropertyKeyName(node.callee.property);
      const objName = node.callee.object?.type === 'Identifier' ? node.callee.object.name : '';
      if (
        (propName === 'getItem' && /^(localStorage|sessionStorage)$/i.test(objName)) ||
        (propName === 'get' && /^cookies?$/i.test(objName))
      ) {
        const keyStr = getStaticString(node.arguments?.[0]);
        if (keyStr && /token|auth|jwt|session|csrf|xsrf|sid/i.test(keyStr) && keyStr.length <= 64) {
          detectedTokenKeys.add(keyStr);
        }
      }
      if (propName === 'setRequestHeader') {
        const hdr = getStaticString(node.arguments?.[0])?.toLowerCase();
        if (hdr && AUTH_HEADER_NAMES.has(hdr)) detectedHeaders.add(hdr);
      }
    }
  });

  // Pass 1b: Resolve composed string constants (e.g. const API = BASE + '/v1', const PREFIX = `/${proxy}/api/v1`, or GraphQL queries with `${FRAG}`)
  for (const { name, init, scopeKey, fnStack } of composedVarNodes) {
    const res = evalStringExprDetailed(init, 0, { n: 0 }, new Set(), false, fnStack || []);
    if (!res || !res.value) continue;
    if (res.value.length <= 16384) {
      const gql = parseGraphqlString(res.value);
      if (gql) {
        gqlStrings.set(name, gql);
      }
    }
    if (res.value.length > 180) {
      if (res.value.length <= 4096 && /\bfragment\s+[A-Za-z_][A-Za-z0-9_]*\s+on\b/.test(res.value)) {
        recordScopedStringConst(scopeKey || 'program', name, res.value);
      }
      continue;
    }
    if (!res.leadingDynamic && !res.value.includes(':')) {
      recordScopedStringConst(scopeKey || 'program', name, res.value);
      if (isValidBasePrefix(res.value) && PREFIX_VAR_NAME_RE.test(name) && !ENDPOINT_VAR_NOISE_RE.test(name)) {
        baseUrls.add(res.value);
        addPrefixHint({ prefix: res.value, dynamic: false, source: `const:${name}` });
      }
    } else if (res.leadingDynamic && looksLikeDynamicApiUrl(res.value)) {
      recordScopedDynamicConst(scopeKey || 'program', name, res);
      addPrefixHint({ prefix: res.value, dynamic: true, source: `const:${name}` });
    }
  }

  // Pass 1c: Track HTTP client instances created with baseURL/baseUrl
  // Supports both `axios.create({ baseURL: '/api/v1' })` and top-level minified `oazapfts` (`var m = { headers: {}, baseUrl: '/api' }, h = u(m)`)
  for (const { name, init, scopeKey } of clientCreateNodes) {
    const callee = unwrapCallee(init.callee);
    const calleeName = getCalleeName(callee);
    const isNamedFactory = /^(create|createRequest|createHttp|createClient|HttpClient|Axios|defaults)$/i.test(calleeName);
    const isMinifiedSingleArgFactory =
      scopeKey === 'program' && Boolean(calleeName && calleeName.length <= 2) && (init.arguments?.length || 0) === 1;
    if (!isNamedFactory && !isMinifiedSingleArgFactory) continue;

    const cfgArg = unwrapExpr(init.arguments?.[0]);
    if (cfgArg?.type === 'ObjectExpression') {
      for (const prop of cfgArg.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (!k || !BASE_URL_PROP_KEYS.has(k)) continue;
        if (isMinifiedSingleArgFactory && k !== 'baseUrl' && k !== 'baseURL') continue;
        const evaled = evalStringExprDetailed(prop.value, 0, { n: 0 }, new Set(), false);
        if (!evaled || !evaled.value) continue;
        const isDyn = evaled.leadingDynamic || evaled.value.includes(':');
        if (!isDyn && isValidBasePrefix(evaled.value)) {
          recordScopedClientBaseUrl(scopeKey, name, { prefix: evaled.value, dynamic: false });
          baseUrls.add(evaled.value);
          addPrefixHint({ prefix: evaled.value, dynamic: false, wrapperName: name, source: `client:${name}` });
        } else if (
          !isMinifiedSingleArgFactory &&
          isDyn &&
          (looksLikeDynamicApiUrl(evaled.value) || /^\/?:[a-zA-Z_][a-zA-Z0-9_]*\/[a-zA-Z0-9_/-]+$/.test(evaled.value))
        ) {
          recordScopedClientBaseUrl(scopeKey, name, { prefix: evaled.value, dynamic: true });
          addPrefixHint({ prefix: evaled.value, dynamic: true, wrapperName: name, source: `client:${name}` });
        }
      }
    } else if (cfgArg?.type === 'Identifier') {
      const cfgMap = isMinifiedSingleArgFactory
        ? scopeObjectConsts.get('program')?.get(cfgArg.name)
        : scopeObjectConsts.get(scopeKey)?.get(cfgArg.name) || scopeObjectConsts.get('program')?.get(cfgArg.name);
      if (cfgMap) {
        const rawBase = cfgMap.get('baseUrl') || cfgMap.get('baseURL') || (isNamedFactory ? cfgMap.get('apiPrefix') : '');
        if (rawBase && isValidBasePrefix(rawBase)) {
          recordScopedClientBaseUrl(scopeKey, name, { prefix: rawBase, dynamic: false });
          baseUrls.add(rawBase);
          addPrefixHint({ prefix: rawBase, dynamic: false, wrapperName: name, source: `client:${name}` });
        }
      }
    }
  }

  function lookupClientBaseUrl(clientName, fnStack = []) {
    if (!clientName) return null;
    for (let i = fnStack.length - 1; i >= 0; i--) {
      const fn = fnStack[i];
      const hit = scopeClientBaseUrls.get(fn)?.get(clientName);
      if (hit) return hit;
      if (getFnParamNames(fn).has(clientName) || scopeDeclaredVars.get(fn)?.has(clientName)) {
        return null;
      }
    }
    return scopeClientBaseUrls.get('program')?.get(clientName) || null;
  }

  // Pass 1d: Detect request wrapper functions that prepend a static or dynamic prefix to param / param.path / param.url
  function matchesParamUrlRef(rawNode, paramNames) {
    const n = unwrapExpr(rawNode);
    if (!n) return null;
    if (n.type === 'Identifier' && paramNames.has(n.name)) {
      return { param: n.name, key: null };
    }
    if (n.type === 'MemberExpression' && !n.computed && n.object?.type === 'Identifier' && paramNames.has(n.object.name)) {
      const prop = getPropertyKeyName(n.property);
      if (prop && /^(path|url|api|endpoint)$/i.test(prop)) {
        return { param: n.object.name, key: prop };
      }
    }
    return null;
  }

  function splitOriginAndPath(prefixStr) {
    const raw = String(prefixStr || '').trim();
    const m = raw.match(/^(https?:\/\/[^/]+)(\/.*)?$/i);
    if (m) {
      return { origin: m[1], pathPart: m[2] || '' };
    }
    return { origin: '', pathPart: raw };
  }

  function extractPrefixFromWrapperUrlExpr(rawNode, paramNames, localVarExprs) {
    const node = unwrapExpr(rawNode);
    if (!node) return null;
    if (node.type === 'Identifier' && localVarExprs.has(node.name)) {
      return extractPrefixFromWrapperUrlExpr(localVarExprs.get(node.name), paramNames, new Map());
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const parts = [];
      const flatten = (cur) => {
        const u = unwrapExpr(cur);
        if (u?.type === 'BinaryExpression' && u.operator === '+') {
          flatten(u.left);
          flatten(u.right);
        } else if (u) {
          parts.push(u);
        }
      };
      flatten(node);
      const refIdx = parts.findIndex((p) => matchesParamUrlRef(p, paramNames));
      if (refIdx > 0) {
        const ref = matchesParamUrlRef(parts[refIdx], paramNames);
        let acc = '';
        let dynamic = false;
        for (let i = 0; i < refIdx; i++) {
          const ev = evalStringExprDetailed(parts[i], 0, { n: 0 }, paramNames, false);
          if (!ev) return null;
          const partPath = ev.value.replace(/^https?:\/\/[^/]+/i, '');
          if (i === 0 && (ev.leadingDynamic || partPath.includes(':'))) dynamic = true;
          if (partPath.includes(':')) dynamic = true;
          acc += ev.value;
        }
        if (acc && acc !== '/') {
          const { origin, pathPart } = splitOriginAndPath(acc);
          if (origin && pathPart && dynamic) {
            return { prefix: pathPart, origin, dynamic: true, paramKey: ref.key };
          }
          return { prefix: acc, origin: origin || undefined, dynamic, paramKey: ref.key };
        }
      }
    }
    if (node.type === 'TemplateLiteral' && node.expressions?.length > 0) {
      const refIdx = node.expressions.findIndex((e) => matchesParamUrlRef(e, paramNames));
      if (refIdx >= 0) {
        const ref = matchesParamUrlRef(node.expressions[refIdx], paramNames);
        let acc = '';
        let dynamic = false;
        for (let i = 0; i <= refIdx; i++) {
          acc += node.quasis[i]?.value?.cooked ?? node.quasis[i]?.value?.raw ?? '';
          if (i < refIdx) {
            const ev = evalStringExprDetailed(node.expressions[i], 0, { n: 0 }, paramNames, false);
            if (!ev) return null;
            const partPath = ev.value.replace(/^https?:\/\/[^/]+/i, '');
            if (ev.leadingDynamic || partPath.includes(':')) dynamic = true;
            acc += ev.value;
          }
        }
        if (acc && acc !== '/') {
          const { origin, pathPart } = splitOriginAndPath(acc);
          if (origin && pathPart && dynamic) {
            return { prefix: pathPart, origin, dynamic: true, paramKey: ref.key };
          }
          return { prefix: acc, origin: origin || undefined, dynamic, paramKey: ref.key };
        }
      }
    }
    return null;
  }

  function inspectWrapperFunction(fnName, fnNode, fnBodyStack = [fnNode]) {
    if (!fnName || !fnNode || !Array.isArray(fnNode.params) || fnNode.params.length === 0) return;
    const paramNames = new Set();
    for (const p of fnNode.params) {
      if (p.type === 'Identifier') paramNames.add(p.name);
      else if (p.type === 'AssignmentPattern' && p.left?.type === 'Identifier') paramNames.add(p.left.name);
      else if (p.type === 'ObjectPattern') {
        for (const prop of p.properties || []) {
          if (prop.type === 'Property') {
            const vn = prop.value?.type === 'Identifier' ? prop.value.name : prop.value?.left?.name;
            if (vn) paramNames.add(vn);
          }
        }
      }
    }
    if (paramNames.size === 0) return;

    const localVarExprs = new Map();
    const httpCalls = [];
    walkAst(
      fnNode.body,
      (inner, innerCtx) => {
        if (inner.type === 'VariableDeclarator' && inner.id?.type === 'Identifier' && inner.init) {
          localVarExprs.set(inner.id.name, inner.init);
        } else if (inner.type === 'CallExpression' && (inner.arguments?.length || 0) > 0) {
          const c = unwrapCallee(inner.callee);
          const isHttpLikeCall =
            (c?.type === 'Identifier' &&
              (c.name === 'fetch' ||
                c.name === 'axios' ||
                Boolean(lookupClientBaseUrl(c.name, innerCtx.fnStack)) ||
                KNOWN_HTTP_CALLEE_RE.test(c.name))) ||
            (c?.type === 'MemberExpression' &&
              !c.computed &&
              (HTTP_METHOD_PROPS.has((getPropertyKeyName(c.property) || '').toLowerCase()) ||
                FETCH_METHOD_PROPS.has((getPropertyKeyName(c.property) || '').toLowerCase())));
          if (isHttpLikeCall) httpCalls.push({ inner, c, callStack: [...innerCtx.fnStack] });
        }
      },
      { fnStack: fnBodyStack }
    );
    if (httpCalls.length === 0) return;

    /** @type {any} */
    let detected = null;
    for (const { inner, c, callStack } of httpCalls) {
      if (detected) break;
      const args = inner.arguments || [];

      let candidatePrefix = null;
      let defaultMethod = null;
      let urlUsesParam = false;

      if (c?.type === 'MemberExpression' && !c.computed) {
        const pm = (getPropertyKeyName(c.property) || '').toLowerCase();
        if (pm !== 'request' && HTTP_METHOD_PROPS.has(pm)) defaultMethod = pm.toUpperCase();
        const objName = getCalleeObjectName(c);
        const clientHit = objName ? lookupClientBaseUrl(objName, callStack) : null;
        if (clientHit) {
          candidatePrefix = { ...clientHit, paramKey: null };
        }
      }

      const arg0 = unwrapExpr(args[0]);
      if (arg0?.type === 'ObjectExpression') {
        for (const prop of arg0.properties || []) {
          if (prop.type !== 'Property') continue;
          const k = getPropertyKeyName(prop.key);
          if (k === 'url' || k === 'path' || k === 'endpoint') {
            if (matchesParamUrlRef(prop.value, paramNames)) {
              urlUsesParam = true;
            }
            const p = extractPrefixFromWrapperUrlExpr(prop.value, paramNames, localVarExprs);
            if (p) {
              candidatePrefix = p;
              urlUsesParam = true;
            }
          } else if (k === 'method') {
            const mLit = getStaticString(prop.value);
            if (mLit && normalizeMethod(mLit)) defaultMethod = normalizeMethod(mLit);
          } else if (k === 'baseURL' || k === 'baseUrl') {
            const ev = evalStringExprDetailed(prop.value, 0, { n: 0 }, paramNames, false);
            if (ev && ev.value && !candidatePrefix) {
              candidatePrefix = { prefix: ev.value, dynamic: ev.leadingDynamic || ev.value.includes(':'), paramKey: null };
            }
          }
        }
      } else {
        if (matchesParamUrlRef(arg0, paramNames)) {
          urlUsesParam = true;
        }
        const p = extractPrefixFromWrapperUrlExpr(arg0, paramNames, localVarExprs);
        if (p) {
          candidatePrefix = p;
          urlUsesParam = true;
        }
      }

      // Only treat as a request wrapper if the function actually forwards a parameter into the URL!
      // Prevents erasing normal API calls like `const listLogs = (t) => api.get("/logs", { params: { q: t } })`.
      if (urlUsesParam && candidatePrefix && candidatePrefix.prefix) {
        const validStatic = !candidatePrefix.dynamic && isValidBasePrefix(candidatePrefix.prefix);
        const validDynamic =
          candidatePrefix.dynamic &&
          (looksLikeDynamicApiUrl(candidatePrefix.prefix) ||
            /^\/?:[a-zA-Z_][a-zA-Z0-9_]*\/[a-zA-Z0-9_/-]+$/.test(candidatePrefix.prefix));
        if (validStatic || validDynamic) {
          detected = {
            prefix: candidatePrefix.prefix,
            origin: candidatePrefix.origin || undefined,
            dynamic: candidatePrefix.dynamic,
            paramKey: candidatePrefix.paramKey || null,
            defaultMethod
          };
        }
      }
    }

    if (detected) {
      wrapperPrefixes.set(fnName, detected);
      wrapperFnNodes.add(fnNode);
      if (!detected.dynamic) baseUrls.add(detected.prefix);
      addPrefixHint({
        prefix: detected.prefix,
        dynamic: detected.dynamic,
        wrapperName: fnName,
        paramKey: detected.paramKey || undefined,
        source: `wrapper:${fnName}`
      });
    }
  }

  // Fused Pass 1d + 1e: Collect parameterized functions + HTTP-containing function set + intra-file
  // call-site arg shape tracing in ONE single pass (eliminates O(functions) redundant sub-tree walks!)
  /** @type {Map<any, { name: string, fnStack: any[] }>} */
  const candidateWrapperFns = new Map();
  /** @type {Set<any>} */
  const fnsContainingHttpCall = new Set();

  walkAst(program, (node, ctx) => {
    const t = node.type;
    if (t === 'FunctionDeclaration' && node.id?.name) {
      if (Array.isArray(node.params) && node.params.length > 0) {
        candidateWrapperFns.set(node, { name: node.id.name, fnStack: [...(ctx.fnStack || [node])] });
      }
    } else if (
      t === 'VariableDeclarator' &&
      node.id?.type === 'Identifier' &&
      (node.init?.type === 'ArrowFunctionExpression' || node.init?.type === 'FunctionExpression')
    ) {
      if (Array.isArray(node.init.params) && node.init.params.length > 0) {
        candidateWrapperFns.set(node.init, { name: node.id.name, fnStack: [...(ctx.fnStack || []), node.init] });
      }
    } else if (t === 'MethodDefinition' && node.key && node.value) {
      const k = getPropertyKeyName(node.key);
      if (k && Array.isArray(node.value.params) && node.value.params.length > 0) {
        candidateWrapperFns.set(node.value, { name: k, fnStack: [...(ctx.fnStack || []), node.value] });
      }
    } else if (t === 'CallExpression') {
      const callee = unwrapCallee(node.callee);
      const args = node.arguments || [];
      if (args.length > 0 && ctx.fnStack && ctx.fnStack.length > 0) {
        const isHttpLike =
          (callee?.type === 'Identifier' &&
            (callee.name === 'fetch' ||
              callee.name === 'axios' ||
              Boolean(lookupClientBaseUrl(callee.name, ctx.fnStack)) ||
              KNOWN_HTTP_CALLEE_RE.test(callee.name))) ||
          (callee?.type === 'MemberExpression' &&
            !callee.computed &&
            (HTTP_METHOD_PROPS.has((getPropertyKeyName(callee.property) || '').toLowerCase()) ||
              FETCH_METHOD_PROPS.has((getPropertyKeyName(callee.property) || '').toLowerCase())));
        if (isHttpLike) {
          for (let s = 0; s < ctx.fnStack.length; s++) fnsContainingHttpCall.add(ctx.fnStack[s]);
        }
      }
      // Member-method call sites (e.g. `orderApi.createOrder({ ... })`); direct & Webpack calls are handled lexically by Pass 1f
      if (callee?.type === 'MemberExpression' && !callee.computed) {
        const name = getCalleeName(callee);
        if (!name || name.length < 3 || NON_API_UI_RUNTIME_CALLEES.has(name)) return;
        for (let i = 0; i < Math.min(args.length, 3); i++) {
          const arg = unwrapExpr(args[i]);
          if (arg?.type === 'ObjectExpression') {
            const fields = extractObjectFields(arg);
            if (Object.keys(fields).length > 0) {
              if (!fnCallSiteArgFields.has(name)) fnCallSiteArgFields.set(name, []);
              const arr = fnCallSiteArgFields.get(name);
              arr[i] = mergeFieldMaps(arr[i] || {}, fields);
            }
          }
        }
      }
    }
  });

  for (const [fnNode, meta] of candidateWrapperFns.entries()) {
    if (fnsContainingHttpCall.has(fnNode)) {
      inspectWrapperFunction(meta.name, fnNode, meta.fnStack);
    }
  }

  // Pass 1f: Lexically & Webpack-module scoped call-site & Vue/React form/rules schema extraction
  const fnNodeCallSites = options.precomputedFnNodeCallSites || collectProgramCallSiteSchemas(program).fnNodeCallSites;

  function lookupCallSiteArgShape(fnNode, fnName, argIdx) {
    let shape = null;
    if (fnNode && fnNodeCallSites.has(fnNode)) {
      const s = fnNodeCallSites.get(fnNode)?.[argIdx];
      if (s) shape = mergeCallArgShape(shape, s);
    }
    // Cross-chunk ESM call sites are keyed by exact exported FunctionASTNode (zero method/scope collision)
    if (externalCallSiteArgs && fnNode && externalCallSiteArgs.has(fnNode)) {
      const ext = externalCallSiteArgs.get(fnNode)?.[argIdx];
      if (ext) shape = mergeCallArgShape(shape, ext);
    }
    if (fnName && fnName.length >= 3 && fnCallSiteArgFields.has(fnName)) {
      const legacy = fnCallSiteArgFields.get(fnName)?.[argIdx];
      if (legacy && Object.keys(legacy).length > 0) {
        shape = mergeCallArgShape(shape, { fields: legacy, nested: {} });
      }
    }
    return shape;
  }

  function resolveTsNamedFields(typeName, visited = new Set()) {
    if (!typeName || visited.has(typeName)) return null;
    if (tsResolvedFieldsCache.has(typeName)) return tsResolvedFieldsCache.get(typeName);
    const nextVisited = new Set(visited);
    nextVisited.add(typeName);

    if (tsInterfaceDefs.has(typeName)) {
      const def = tsInterfaceDefs.get(typeName);
      let merged = {};
      for (const baseName of def.extendsNames || []) {
        const baseFields = resolveTsNamedFields(baseName, nextVisited);
        if (baseFields) merged = { ...merged, ...baseFields };
      }
      merged = { ...merged, ...(def.fields || {}) };
      tsResolvedFieldsCache.set(typeName, merged);
      return merged;
    }

    if (tsTypeAliasNodes.has(typeName)) {
      const fields = resolveTsTypeToFields(tsTypeAliasNodes.get(typeName), nextVisited);
      tsResolvedFieldsCache.set(typeName, fields);
      return fields;
    }

    return null;
  }

  function resolveTsTypeToFields(typeNode, visited = new Set()) {
    if (!typeNode) return null;
    const simple = tsTypeToSimple(typeNode, code);
    if (simple.type === 'object' && simple.fields) {
      return simple.fields;
    }
    if (simple.type === 'ref' && simple.refName) {
      if (simple.typeArgs?.length > 0) {
        const utilFields = applyTsUtilityType(simple.refName, simple.typeArgs, (argNode) =>
          resolveTsTypeToFields(argNode, visited)
        );
        if (utilFields) return utilFields;
      }
      return resolveTsNamedFields(simple.refName, visited);
    }
    if (simple.type === 'intersection' && Array.isArray(simple.members)) {
      let merged = {};
      let foundAny = false;
      for (const m of simple.members) {
        const sub = resolveTsTypeToFields(m, visited);
        if (sub && Object.keys(sub).length > 0) {
          merged = { ...merged, ...sub };
          foundAny = true;
        }
      }
      return foundAny ? merged : null;
    }
    return null;
  }

  // Helper: inspect TS parameter annotations on the enclosing function (in --repo mode)
  function inferRepoFnParamSchemas(fnNode) {
    const out = {};
    if (!fnNode || !Array.isArray(fnNode.params)) return out;
    for (const p of fnNode.params) {
      const isDefaultParam = p.type === 'AssignmentPattern';
      const target = isDefaultParam ? p.left : p;
      const ann = p.typeAnnotation?.typeAnnotation || target?.typeAnnotation?.typeAnnotation;
      if (!target || !ann) continue;

      if (target.type === 'ObjectPattern') {
        const objFields = resolveTsTypeToFields(ann);
        if (objFields) {
          for (const prop of target.properties || []) {
            if (prop.type !== 'Property') continue;
            const propKey = getPropertyKeyName(prop.key);
            if (!propKey || !objFields[propKey]) continue;
            const hasPropDefault = prop.value?.type === 'AssignmentPattern';
            const localNode = hasPropDefault ? prop.value.left : prop.value;
            const localName = localNode?.type === 'Identifier' ? localNode.name : propKey;
            const fieldMeta = objFields[propKey];
            out[localName] = {
              kind: 'scalar',
              meta: {
                type: fieldMeta.type || 'string',
                enum: fieldMeta.enum,
                required: hasPropDefault || isDefaultParam ? false : Boolean(fieldMeta.required),
                description: fieldMeta.description
              },
              source: 'repo-ts'
            };
          }
        }
        continue;
      }

      const name = target.type === 'Identifier' ? target.name : null;
      if (!name) continue;
      const objFields = resolveTsTypeToFields(ann);
      if (objFields) {
        out[name] = { kind: 'object', fields: objFields, source: 'repo-ts' };
      } else {
        const simple = tsTypeToSimple(ann, code);
        out[name] = {
          kind: 'scalar',
          meta: { type: simple.type, enum: simple.enum, required: !p.optional && !isDefaultParam },
          source: 'repo-ts'
        };
      }
    }
    return out;
  }

  // Helper: collect local object variables, FormData, URLSearchParams, destructuring & param member reads inside fnNode
  const fnBindingsCache = new WeakMap();
  function collectFnBindings(fnNode, fnSchemas) {
    if (!fnNode) return { localObjects: new Map(), paramFields: new Map(), paramIndexByName: new Map() };
    if (fnBindingsCache.has(fnNode)) return fnBindingsCache.get(fnNode);

    const localObjects = new Map();
    const localContentTypes = new Map();
    const paramFields = new Map();
    const paramIndexByName = new Map();
    const paramPropAlias = new Map(); // localVar -> { paramIdx, propKey } (e.g. `function _({ activityCreateDto: e })`)

    (fnNode.params || []).forEach((p, idx) => {
      const target = p.type === 'AssignmentPattern' ? p.left : p;
      if (target?.type === 'Identifier') {
        paramIndexByName.set(target.name, idx);
      } else if (target?.type === 'ObjectPattern') {
        const fields = {};
        for (const prop of target.properties || []) {
          if (prop.type === 'Property') {
            if (prop.computed && prop.key?.type !== 'Literal') continue;
            const k = getPropertyKeyName(prop.key);
            if (k && !UNSAFE_OBJ_KEYS.has(k)) {
              fields[k] = { type: 'string', required: false };
              const valTarget = prop.value?.type === 'AssignmentPattern' ? prop.value.left : prop.value;
              if (valTarget?.type === 'Identifier') {
                paramPropAlias.set(valTarget.name, { paramIdx: idx, propKey: k });
              }
            }
          }
        }
        paramFields.set(`__arg${idx}`, fields);
      }
    });

    walkAst(fnNode.body, (inner) => {
      // const payload = { ... } / Object.assign({}, ...) / new URLSearchParams({ ... }) / new FormData()
      if (inner.type === 'VariableDeclarator' && inner.id?.type === 'Identifier' && inner.init) {
        const varName = inner.id.name;
        const init = unwrapExpr(inner.init);
        if (init?.type === 'ObjectExpression') {
          localObjects.set(varName, extractObjectFields(init, localObjects, fnSchemas));
        } else if (
          init?.type === 'CallExpression' &&
          init.callee?.type === 'MemberExpression' &&
          init.callee.object?.name === 'Object' &&
          getPropertyKeyName(init.callee.property) === 'assign'
        ) {
          let merged = {};
          for (const a of init.arguments || []) {
            const ua = unwrapExpr(a);
            if (ua?.type === 'ObjectExpression') {
              merged = mergeFieldMaps(merged, extractObjectFields(ua, localObjects, fnSchemas));
            } else if (ua?.type === 'Identifier' && localObjects.has(ua.name)) {
              merged = mergeFieldMaps(merged, localObjects.get(ua.name));
            }
          }
          if (Object.keys(merged).length > 0) localObjects.set(varName, merged);
        } else if (init?.type === 'NewExpression' && init.callee?.type === 'Identifier') {
          if (init.callee.name === 'FormData') {
            localObjects.set(varName, {});
            localContentTypes.set(varName, 'multipart/form-data');
          } else if (init.callee.name === 'URLSearchParams') {
            const a0 = unwrapExpr(init.arguments?.[0]);
            localObjects.set(varName, a0?.type === 'ObjectExpression' ? extractObjectFields(a0, localObjects, fnSchemas) : {});
            localContentTypes.set(varName, 'application/x-www-form-urlencoded');
          }
        }
      }

      // const { a, b } = param
      if (inner.type === 'VariableDeclarator' && inner.id?.type === 'ObjectPattern' && inner.init?.type === 'Identifier') {
        const src = inner.init.name;
        if (paramIndexByName.has(src)) {
          const fields = paramFields.get(src) || {};
          for (const prop of inner.id.properties || []) {
            if (prop.type === 'Property') {
              const k = getPropertyKeyName(prop.key);
              if (k) fields[k] = { type: 'string', required: false };
            }
          }
          paramFields.set(src, fields);
        }
      }

      // fd.append('key', val) / sp.set('key', val)
      if (inner.type === 'CallExpression' && inner.callee?.type === 'MemberExpression' && !inner.callee.computed) {
        const objName = inner.callee.object?.type === 'Identifier' ? inner.callee.object.name : null;
        const propName = getPropertyKeyName(inner.callee.property);
        if (objName && (propName === 'append' || propName === 'set') && localObjects.has(objName)) {
          const keyStr = getStaticString(inner.arguments?.[0]);
          if (keyStr) {
            const map = localObjects.get(objName);
            const vNode = unwrapExpr(inner.arguments?.[1]);
            const valType = vNode?.type === 'Literal' ? typeof vNode.value : 'string';
            map[keyStr] = { type: valType, required: false };
          }
        }
      }

      // payload.extra = val
      if (
        inner.type === 'AssignmentExpression' &&
        inner.left?.type === 'MemberExpression' &&
        !inner.left.computed &&
        inner.left.object?.type === 'Identifier'
      ) {
        const objName = inner.left.object.name;
        const propName = getPropertyKeyName(inner.left.property);
        if (propName && localObjects.has(objName)) {
          const map = localObjects.get(objName);
          const vNode = unwrapExpr(inner.right);
          map[propName] = {
            type: vNode?.type === 'Literal' ? typeof vNode.value : 'string',
            required: false,
            example: vNode?.type === 'Literal' ? vNode.value : undefined
          };
        }
      }

      // Member reads on function param: payload.fieldName
      if (inner.type === 'MemberExpression' && !inner.computed && inner.object?.type === 'Identifier') {
        const objName = inner.object.name;
        const propName = getPropertyKeyName(inner.property);
        if (
          paramIndexByName.has(objName) &&
          propName &&
          propName.length > 1 &&
          !/^(length|map|filter|forEach|reduce|slice|trim|toString|valueOf|hasOwnProperty|keys|values|entries|then|catch|finally|constructor|prototype)$/i.test(
            propName
          )
        ) {
          const fields = paramFields.get(objName) || {};
          if (!fields[propName]) fields[propName] = { type: 'string', required: false };
          paramFields.set(objName, fields);
        }
      }
    });

    const result = { localObjects, localContentTypes, paramFields, paramIndexByName, paramPropAlias };
    fnBindingsCache.set(fnNode, result);
    return result;
  }

  function extractContentTypeFromHeadersNode(headersNode) {
    const obj = unwrapExpr(headersNode);
    if (!obj || obj.type !== 'ObjectExpression') return '';
    for (const prop of obj.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      if (k && k.toLowerCase() === 'content-type') {
        const val = getStaticString(prop.value);
        if (val) return val.split(';')[0].trim().toLowerCase();
      }
    }
    return '';
  }

  function extractFromPayloadNode(rawPayloadNode, fnSchemas, bindings, fnName = '', fnNode = null) {
    const payloadNode = unwrapExpr(rawPayloadNode);
    if (!payloadNode) return { fields: {}, graphql: null, schemaSources: [], contentType: '' };

    // Unwrap JSON.stringify(arg)
    if (
      payloadNode.type === 'CallExpression' &&
      payloadNode.callee?.type === 'MemberExpression' &&
      payloadNode.callee.object?.name === 'JSON' &&
      payloadNode.callee.property?.name === 'stringify' &&
      payloadNode.arguments?.[0]
    ) {
      const sub = extractFromPayloadNode(payloadNode.arguments[0], fnSchemas, bindings, fnName, fnNode);
      return { ...sub, contentType: sub.contentType || 'application/json' };
    }

    // Unwrap qs.stringify(arg) / querystring.stringify(arg)
    if (
      payloadNode.type === 'CallExpression' &&
      payloadNode.callee?.type === 'MemberExpression' &&
      /^(qs|querystring|Qs)$/i.test(payloadNode.callee.object?.name || '') &&
      getPropertyKeyName(payloadNode.callee.property) === 'stringify' &&
      payloadNode.arguments?.[0]
    ) {
      const sub = extractFromPayloadNode(payloadNode.arguments[0], fnSchemas, bindings, fnName, fnNode);
      return { ...sub, contentType: 'application/x-www-form-urlencoded' };
    }

    // Object.assign({}, a, b)
    if (
      payloadNode.type === 'CallExpression' &&
      payloadNode.callee?.type === 'MemberExpression' &&
      payloadNode.callee.object?.name === 'Object' &&
      getPropertyKeyName(payloadNode.callee.property) === 'assign'
    ) {
      let merged = {};
      const sources = new Set();
      for (const a of payloadNode.arguments || []) {
        const sub = extractFromPayloadNode(a, fnSchemas, bindings, fnName, fnNode);
        merged = mergeFieldMaps(merged, sub.fields);
        for (const s of sub.schemaSources) sources.add(s);
      }
      return { fields: merged, graphql: null, schemaSources: [...sources], contentType: '' };
    }

    // new URLSearchParams({ ... })
    if (payloadNode.type === 'NewExpression' && payloadNode.callee?.type === 'Identifier' && payloadNode.callee.name === 'URLSearchParams') {
      const sub = extractFromPayloadNode(payloadNode.arguments?.[0], fnSchemas, bindings, fnName, fnNode);
      return { ...sub, contentType: 'application/x-www-form-urlencoded' };
    }

    // new FormData()
    if (payloadNode.type === 'NewExpression' && payloadNode.callee?.type === 'Identifier' && payloadNode.callee.name === 'FormData') {
      return { fields: {}, graphql: null, schemaSources: [], contentType: 'multipart/form-data' };
    }

    // Identifier referring to typed function param (--repo), local object/FormData/URLSearchParams, destructured param, or caller-site arg!
    if (payloadNode.type === 'Identifier') {
      const idName = payloadNode.name;
      const inferredCt = bindings?.localContentTypes?.get(idName) || '';
      if (fnSchemas[idName]?.kind === 'object') {
        return { fields: fnSchemas[idName].fields, graphql: null, schemaSources: ['repo-ts'], contentType: inferredCt };
      }
      let fields = {};
      const sources = new Set();
      if (bindings?.localObjects?.has(idName)) {
        const lo = bindings.localObjects.get(idName);
        if (Object.keys(lo).length > 0) {
          fields = mergeFieldMaps(fields, lo);
          sources.add('bundle-callsite');
        }
      }
      if (bindings?.paramFields?.has(idName)) {
        const pf = bindings.paramFields.get(idName);
        if (Object.keys(pf).length > 0) {
          fields = mergeFieldMaps(fields, pf);
          sources.add('bundle-callsite');
        }
      }
      if (bindings?.paramIndexByName?.has(idName)) {
        const pIdx = bindings.paramIndexByName.get(idName);
        const callSiteShape = lookupCallSiteArgShape(fnNode, fnName, pIdx);
        if (callSiteShape?.fields && Object.keys(callSiteShape.fields).length > 0) {
          fields = mergeFieldMaps(fields, callSiteShape.fields);
          sources.add('bundle-callsite');
        }
      }
      if (bindings?.paramPropAlias?.has(idName)) {
        const { paramIdx, propKey } = bindings.paramPropAlias.get(idName);
        const callSiteShape = lookupCallSiteArgShape(fnNode, fnName, paramIdx);
        const dtoFields =
          callSiteShape?.nested && Object.hasOwn(callSiteShape.nested, propKey)
            ? callSiteShape.nested[propKey]
            : null;
        if (dtoFields && Object.keys(dtoFields).length > 0) {
          fields = mergeFieldMaps(fields, dtoFields);
          sources.add('bundle-callsite');
        }
      }
      return { fields, graphql: null, schemaSources: [...sources], contentType: inferredCt };
    }

    if (payloadNode.type === 'ObjectExpression') {
      let opName = '';
      let gqlParsed = null;
      let variablesNode = null;
      for (const prop of payloadNode.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (k === 'operationName' && prop.value?.type === 'Literal' && typeof prop.value.value === 'string') {
          opName = prop.value.value;
        }
        if (k === 'query') {
          if (prop.value?.type === 'Literal' && typeof prop.value.value === 'string') {
            gqlParsed = parseGraphqlString(prop.value.value);
          } else if (prop.value?.type === 'TemplateLiteral') {
            const rawTpl = (prop.value.quasis || []).map((q) => q.value?.cooked ?? q.value?.raw ?? '').join(' ');
            gqlParsed = parseGraphqlString(rawTpl);
          } else if (prop.value?.type === 'Identifier' && gqlStrings.has(prop.value.name)) {
            gqlParsed = gqlStrings.get(prop.value.name);
          }
        }
        if (k === 'variables') {
          variablesNode = prop.value;
        }
      }
      if (opName || gqlParsed) {
        const callSiteVars =
          variablesNode?.type === 'ObjectExpression'
            ? extractObjectFields(variablesNode, bindings?.localObjects, fnSchemas)
            : {};
        // Authoritative GraphQL variable declarations ($id: ID!) must NOT be overwritten by untyped JS object spreads
        const varFields = mergeFieldMaps(callSiteVars, gqlParsed?.variables || {});
        const sources = new Set();
        if (gqlParsed) sources.add('graphql');
        if (variablesNode?.type === 'ObjectExpression') {
          sources.add('bundle-callsite');
          for (const prop of variablesNode.properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k && prop.value?.type === 'Identifier' && fnSchemas[prop.value.name]?.kind === 'scalar') {
              varFields[k] = { ...varFields[k], ...fnSchemas[prop.value.name].meta };
              sources.add('repo-ts');
            }
          }
        }
        return {
          fields: varFields,
          graphql: {
            operationName: opName || gqlParsed?.operationName || '',
            graphqlType: gqlParsed?.graphqlType || (/^(update|create|delete|set|mutate)/i.test(opName) ? 'mutation' : 'query'),
            graphqlQuery: gqlParsed?.query || ''
          },
          schemaSources: [...sources]
        };
      }
      // Normal REST object payload
      const fields = extractObjectFields(payloadNode, bindings?.localObjects, fnSchemas);
      const sources = new Set();
      if (Object.keys(fields).length > 0) sources.add('bundle-callsite');
      for (const prop of payloadNode.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (k && prop.value?.type === 'Identifier' && fnSchemas[prop.value.name]?.kind === 'scalar') {
          fields[k] = { ...fields[k], ...fnSchemas[prop.value.name].meta };
          sources.add('repo-ts');
        }
      }
      return { fields, graphql: null, schemaSources: [...sources] };
    }

    return { fields: {}, graphql: null, schemaSources: [] };
  }

  // Decide whether a candidate resolves to capabilities or unresolved queue
  const defaultSingleBaseUrl = baseUrls.size === 1 ? [...baseUrls][0] : '';

  function emitEndpointCandidate({
    method,
    methodExplicit,
    urlEval,
    exprNode = null,
    explicitBase = null, // { prefix, dynamic } | null
    urlKey = null,
    extractionKind = 'direct-call',
    symbolName = '',
    description = '',
    operationName = '',
    graphqlType = '',
    graphqlQuery = '',
    queryParams = {},
    bodyParams = {},
    schemaSources = [],
    headers = {},
    contentType = '',
    isRawFetch = false
  }) {
    if (!urlEval || !urlEval.value) return false;
    const rawUrl = normalizeOpenApiBraces(urlEval.value.trim());
    const mergedQueryParams =
      urlEval.inlineQueryParams && Object.keys(urlEval.inlineQueryParams).length > 0
        ? mergeFieldMaps(urlEval.inlineQueryParams, queryParams)
        : queryParams;
    const mergedSchemaSources =
      urlEval.inlineQueryParams && Object.keys(urlEval.inlineQueryParams).length > 0
        ? [...new Set([...schemaSources, 'bundle-callsite'])]
        : schemaSources;
    const span = spanFromNode(exprNode, lineOffsets);
    const expr = snippetFromNode(code, exprNode);

    // Case 1: Dynamic prefix from wrapper/client (e.g. `/${proxy}/api/v1` + `/resource-ql?name=i18n_:locale`)
    if (explicitBase?.dynamic) {
      if (!looksLikeApiUrl(rawUrl) && !looksLikeDynamicApiUrl(rawUrl)) return false;
      const combined = joinPrefixAndPath(explicitBase.prefix, rawUrl);
      unresolved.push({
        method,
        methodExplicit,
        rawPath: rawUrl,
        pathTemplate: combined,
        prefixTemplate: explicitBase.prefix,
        origin: explicitBase.origin || undefined,
        unresolvedPrefix: true,
        expr: expr || `${explicitBase.prefix} + ${rawUrl}`,
        chunk: filename,
        span,
        reason: `Dynamic prefix "${explicitBase.prefix}" from request wrapper could not be statically resolved`,
        symbolName,
        description,
        queryParams: mergedQueryParams,
        bodyParams,
        headers,
        evidence: [evidenceTag],
        extractionKind,
        urlKey,
        schemaSources: mergedSchemaSources,
        sourceFile: filename
      });
      return true;
    }

    // Case 2: Direct dynamic leading prefix in URL expression (e.g. `${systemKey}-proxy/api/v1/acf-ql` or `/${proxy}/api/v1/resource-ql`)
    if (urlEval.leadingDynamic) {
      if (!looksLikeDynamicApiUrl(rawUrl)) return false;
      // Preserve suffix modifiers attached to the dynamic prefix segment (e.g. `/:systemKey-proxy` instead of dropping `-proxy`!)
      const m = rawUrl.match(/^(\/?[a-zA-Z0-9_.-]*:[a-zA-Z_][a-zA-Z0-9_]*[a-zA-Z0-9_.-]*)(\/.*)$/);
      const prefixSeg = m ? (m[1].startsWith('/') ? m[1] : `/${m[1]}`) : '';
      const staticTail = m ? m[2] : rawUrl;
      unresolved.push({
        method,
        methodExplicit,
        rawPath: staticTail,
        pathTemplate: rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`,
        prefixTemplate: prefixSeg,
        unresolvedPrefix: true,
        expr: expr || rawUrl,
        chunk: filename,
        span,
        reason: `Dynamic leading prefix "${prefixSeg || rawUrl}" could not be statically resolved`,
        symbolName,
        description,
        queryParams: mergedQueryParams,
        bodyParams,
        headers,
        evidence: [evidenceTag],
        extractionKind,
        urlKey,
        schemaSources: mergedSchemaSources,
        sourceFile: filename
      });
      return true;
    }

    if (!looksLikeApiUrl(rawUrl)) return false;

    // Determine static baseUrl to attach without corrupting already-prefixed paths
    let effectiveBase = '';
    if (explicitBase?.prefix && !explicitBase.dynamic) {
      if (!rawUrl.startsWith(explicitBase.prefix) && !/^https?:\/\//i.test(rawUrl)) {
        effectiveBase = explicitBase.prefix;
      }
    } else if (
      !isRawFetch &&
      defaultSingleBaseUrl &&
      !/^https?:\/\//i.test(rawUrl) &&
      !rawUrl.startsWith(defaultSingleBaseUrl) &&
      !KNOWN_API_PREFIX_RE.test(rawUrl) &&
      rawUrl !== '/graphql' &&
      rawUrl !== '/gql'
    ) {
      // Only auto-apply file-level single baseUrl when path isn't already rooted at another API/gateway prefix
      effectiveBase = defaultSingleBaseUrl;
    }

    capabilities.push({
      method,
      methodExplicit,
      url: rawUrl,
      baseUrl: effectiveBase,
      symbolName,
      description,
      operationName,
      graphqlType,
      graphqlQuery,
      queryParams: mergedQueryParams,
      bodyParams,
      headers,
      contentType: contentType || undefined,
      evidence: [evidenceTag],
      extractionKind,
      urlKey,
      schemaSources: mergedSchemaSources,
      sourceFile: filename,
      span
    });
    return true;
  }

  // Fused Pass 2 (CallExpressions + standalone ObjectExpressions + PermissionGates in ONE single AST walk!)
  const visitedConfigObjects = new WeakSet();
  const gateSource = options.gateSource || (evidenceTag === 'repo' ? 'repo' : 'static');
  const permGateCollector = createPermissionGateCollector({
    code,
    filename,
    gateSource,
    lineOffsets,
    stringConsts,
    objectConsts,
    objectConstNodes
  });

  const visitPass2a = (node, ctx) => {
    // Do not emit the request wrapper's own internal forwarding call as a fake capability
    if (node.type !== 'CallExpression') return;
    if (ctx.fnNode && wrapperFnNodes.has(ctx.fnNode)) return;
    const args = node.arguments || [];
    if (args.length === 0) return;

    const callee = unwrapCallee(node.callee);
    const calleeName = getCalleeName(callee);
    const calleeObjName = getCalleeObjectName(callee);
    const fnStack = ctx.fnStack || [];
    const calleeWrapperPrefix =
      (calleeName && wrapperPrefixes.get(calleeName)) ||
      (calleeObjName && lookupClientBaseUrl(calleeObjName, fnStack)) ||
      (callee?.type === 'Identifier' && lookupClientBaseUrl(callee.name, fnStack)) ||
      null;

    // Fast-skip unmistakable UI/DOM/stdlib calls (e.g. 10,000x React.createElement) before touching schemas or JSDoc
    if (!calleeWrapperPrefix && calleeName && NON_API_UI_RUNTIME_CALLEES.has(calleeName)) return;

    const fnSchemas = inferRepoFnParamSchemas(ctx.fnNode);
    const bindings = collectFnBindings(ctx.fnNode, fnSchemas);
    const fnParams = getFnParamNames(ctx.fnNode);
    let jsDocResolved = false;
    let jsDocVal = '';
    const getJsDoc = () => {
      if (!jsDocResolved) {
        jsDocResolved = true;
        jsDocVal =
          extractLeadingJsDoc(code, ctx.exportNode?.start) ||
          extractLeadingJsDoc(code, ctx.fnNode?.start) ||
          extractLeadingJsDoc(code, ctx.declNode?.start) ||
          extractLeadingJsDoc(code, node.start);
      }
      return jsDocVal;
    };

    // Helper to extract from an options/config object ({ url/endpoint/path/api, method, params, data/body })
    function tryConfigObject(objNode, forcedMethod = null, extractionKind = 'wrapper-call') {
      const obj = unwrapExpr(objNode);
      if (!obj || obj.type !== 'ObjectExpression') return false;
      let urlNode = null;
      let urlKey = null;
      let methodNode = null;
      let paramsNode = null;
      let dataNode = null;
      let headersNode = null;
      let baseUrlNode = null;
      let hasRouterKey = false;
      let hasRequestSignal = Boolean(forcedMethod || calleeWrapperPrefix || KNOWN_HTTP_CALLEE_RE.test(calleeName));
      const spreadParamNames = [];

      for (const prop of obj.properties || []) {
        if (prop.type === 'SpreadElement') {
          const arg = unwrapExpr(prop.argument);
          if (arg?.type === 'Identifier' && bindings?.paramIndexByName?.has(arg.name)) {
            spreadParamNames.push(arg.name);
          }
          continue;
        }
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (!k) continue;
        if (ROUTER_ONLY_KEYS.has(k)) hasRouterKey = true;
        if (REQUEST_SIGNAL_KEYS.has(k)) hasRequestSignal = true;
        if (k === 'url' || k === 'endpoint') {
          urlNode = prop.value;
          urlKey = k;
        } else if ((k === 'path' || k === 'api' || k === 'uri') && !urlNode) {
          urlNode = prop.value;
          urlKey = k;
        } else if (k === 'method') methodNode = prop.value;
        else if (k === 'params' || k === 'query') paramsNode = prop.value;
        else if (k === 'data' || k === 'body' || k === 'payload') dataNode = prop.value;
        else if (k === 'headers') headersNode = prop.value;
        else if (BASE_URL_PROP_KEYS.has(k)) baseUrlNode = prop.value;
      }

      if (!urlNode) return false;
      // Guard against Vue/React Router objects ({ path: '/orders', component: ... })
      if ((urlKey === 'path' || urlKey === 'api' || urlKey === 'uri') && (hasRouterKey || !hasRequestSignal)) return false;
      if (hasRouterKey && !methodNode && !dataNode && !paramsNode) return false;

      const urlEval = evalStringExprDetailed(urlNode, 0, { n: 0 }, fnParams, true, fnStack);
      if (!urlEval) return false;

      let methodStr = forcedMethod;
      let methodExplicit = Boolean(forcedMethod);
      if (!methodStr && methodNode) {
        const mVal = evalStringExpr(methodNode, 0, { n: 0 }, fnParams, fnStack);
        methodStr = normalizeMethod(mVal);
        if (!methodStr) return false; // Explicitly reject invalid methods like method: "render"
        methodExplicit = true;
      }
      if (!methodStr && calleeWrapperPrefix?.defaultMethod) {
        methodStr = calleeWrapperPrefix.defaultMethod;
        methodExplicit = false;
      }
      if (!methodStr) {
        methodStr = dataNode ? 'POST' : 'GET';
        methodExplicit = false;
      }

      let explicitBase = calleeWrapperPrefix || null;
      if (baseUrlNode) {
        const bEval = evalStringExprDetailed(baseUrlNode, 0, { n: 0 }, fnParams, true, fnStack);
        if (bEval?.value) {
          explicitBase = { prefix: bEval.value, dynamic: bEval.leadingDynamic || bEval.value.includes(':') };
        }
      }

      const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
      const bodyInfo = extractFromPayloadNode(dataNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
      let finalQueryFields = queryInfo.fields;
      let finalBodyFields = bodyInfo.fields;
      const schemaSources = new Set([...queryInfo.schemaSources, ...bodyInfo.schemaSources]);

      // Spread-config wrappers (`@hey-api/openapi-ts`, `openapi-fetch`): `j4 = e => client.post({ url: '/login', ...e })`
      // Recover `{ body: {...}, query: {...} }` fields from verified call sites of `j4`!
      if (spreadParamNames.length > 0) {
        for (const spName of spreadParamNames) {
          const pIdx = bindings.paramIndexByName.get(spName);
          const shape = lookupCallSiteArgShape(ctx.fnNode, ctx.fnName, pIdx);
          if (!shape?.nested) continue;
          const nestedBody = shape.nested.body || shape.nested.data || shape.nested.payload;
          if (nestedBody && Object.keys(nestedBody).length > 0) {
            finalBodyFields = mergeFieldMaps(finalBodyFields, nestedBody);
            schemaSources.add('bundle-callsite');
          }
          const nestedQuery = shape.nested.query || shape.nested.params;
          if (nestedQuery && Object.keys(nestedQuery).length > 0) {
            finalQueryFields = mergeFieldMaps(finalQueryFields, nestedQuery);
            schemaSources.add('bundle-callsite');
          }
        }
      }

      const headerContentType = extractContentTypeFromHeadersNode(headersNode);

      const emitted = emitEndpointCandidate({
        method: methodStr,
        methodExplicit,
        urlEval,
        exprNode: urlNode,
        explicitBase,
        urlKey,
        extractionKind,
        symbolName: ctx.fnName || '',
        description: getJsDoc(),
        operationName: bodyInfo.graphql?.operationName || '',
        graphqlType: bodyInfo.graphql?.graphqlType || '',
        graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
        queryParams: finalQueryFields,
        bodyParams: finalBodyFields,
        contentType: headerContentType || bodyInfo.contentType || '',
        schemaSources: [...schemaSources]
      });
      if (emitted) visitedConfigObjects.add(obj);
      return emitted;
    }

    // Pattern 1: fetch(url, init?)
    if (
      (callee?.type === 'Identifier' && callee.name === 'fetch') ||
      (callee?.type === 'MemberExpression' &&
        callee.object?.name === 'window' &&
        getPropertyKeyName(callee.property) === 'fetch')
    ) {
      const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
      if (urlEval) {
        let methodStr = 'GET';
        let methodExplicit = false;
        let bodyNode = null;
        let fetchHeadersNode = null;
        const { obj: fetchInitObj, contentType: fetchHelperCt } = unwrapOazapftsOptions(args[1]);
        if (fetchInitObj) {
          visitedConfigObjects.add(fetchInitObj);
          for (const prop of fetchInitObj.properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k === 'method') {
              const normM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams, fnStack));
              if (normM) {
                methodStr = normM;
                methodExplicit = true;
              }
            } else if (k === 'body') bodyNode = prop.value;
            else if (k === 'headers') fetchHeadersNode = prop.value;
          }
        }
        if (!methodExplicit && !bodyNode) methodExplicit = true; // fetch(url) is definitively GET
        const bodyInfo = extractFromPayloadNode(bodyNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
        const fetchCt = extractContentTypeFromHeadersNode(fetchHeadersNode) || fetchHelperCt || bodyInfo.contentType || '';
        if (
          emitEndpointCandidate({
            method: methodStr,
            methodExplicit,
            urlEval,
            exprNode: args[0],
            explicitBase: null,
            extractionKind: 'direct-call',
            symbolName: ctx.fnName || '',
            description: getJsDoc(),
            operationName: bodyInfo.graphql?.operationName || '',
            graphqlType: bodyInfo.graphql?.graphqlType || '',
            graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
            queryParams: {},
            bodyParams: bodyInfo.fields,
            contentType: fetchCt,
            schemaSources: bodyInfo.schemaSources,
            isRawFetch: true
          })
        ) {
          return;
        }
      }
    }

    // Pattern 1b: Bare identifier URL-first HTTP calls — request(url, opts?), $fetch(url, opts?), ofetch(url, opts?), ky(url, opts?), axios(url, opts?)
    if (
      callee?.type === 'Identifier' &&
      callee.name !== 'fetch' &&
      BARE_URL_HTTP_CALLEE_RE.test(callee.name) &&
      args[0]?.type !== 'ObjectExpression'
    ) {
      const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
      if (urlEval) {
        let methodStr = calleeWrapperPrefix?.defaultMethod || 'GET';
        let methodExplicit = Boolean(!args[1] && !calleeWrapperPrefix?.defaultMethod);
        let queryFields = {};
        let bodyInfo = { fields: {}, graphql: null, schemaSources: [], contentType: '' };
        let bareHeaderCt = '';
        let explicitBase = calleeWrapperPrefix || null;
        const schemaSources = new Set();

        const { obj: optsObj, contentType: helperCt } = unwrapOazapftsOptions(args[1]);
        if (optsObj) {
          visitedConfigObjects.add(optsObj);
          for (const prop of optsObj.properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k === 'method') {
              const parsedM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams, fnStack));
              if (parsedM) {
                methodStr = parsedM;
                methodExplicit = true;
              }
            } else if (k === 'params' || k === 'query') {
              const qi = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
              queryFields = qi.fields;
              for (const s of qi.schemaSources) schemaSources.add(s);
            } else if (k === 'data' || k === 'body' || k === 'payload') {
              bodyInfo = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
              for (const s of bodyInfo.schemaSources) schemaSources.add(s);
              if (!methodExplicit) methodStr = 'POST';
            } else if (k === 'headers') {
              bareHeaderCt = extractContentTypeFromHeadersNode(prop.value) || bareHeaderCt;
            } else if (BASE_URL_PROP_KEYS.has(k)) {
              const bEval = evalStringExprDetailed(prop.value, 0, { n: 0 }, fnParams, true, fnStack);
              if (bEval?.value) {
                explicitBase = { prefix: bEval.value, dynamic: bEval.leadingDynamic || bEval.value.includes(':') };
              }
            }
          }
        }

        if (
          emitEndpointCandidate({
            method: methodStr,
            methodExplicit,
            urlEval,
            exprNode: args[0],
            explicitBase,
            extractionKind: 'direct-call',
            symbolName: ctx.fnName || '',
            description: getJsDoc(),
            operationName: bodyInfo.graphql?.operationName || '',
            graphqlType: bodyInfo.graphql?.graphqlType || '',
            graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
            queryParams: queryFields,
            bodyParams: bodyInfo.fields,
            contentType: bareHeaderCt || helperCt || bodyInfo.contentType || '',
            schemaSources: [...schemaSources],
            isRawFetch: !explicitBase && /^(?:\$fetch|ofetch|ky|fetchJson|fetchText|fetchBlob|apiFetch)$/i.test(callee.name)
          })
        ) {
          return;
        }
      }
    }

    // Pattern 2: member HTTP methods — axios.get(url, cfg), this.http.post(url, body), defHttp.get({ url, params }), (0, eF.request)(url, opts), proxy.download(url, params, filename)
    if (callee?.type === 'MemberExpression' && !callee.computed) {
      const propName = getPropertyKeyName(callee.property)?.toLowerCase();
      if (propName === 'download' && args.length >= 1) {
        let dlUrlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
        if (dlUrlEval && dlUrlEval.value) {
          const rawVal = dlUrlEval.value.trim();
          if (
            !rawVal.startsWith('/') &&
            !/^https?:\/\//i.test(rawVal) &&
            !STATIC_ASSET_EXT_RE.test(rawVal) &&
            RELATIVE_DOWNLOAD_PATH_RE.test(rawVal)
          ) {
            dlUrlEval = { ...dlUrlEval, value: `/${rawVal}` };
          }
          const bodyInfo = args[1]
            ? extractFromPayloadNode(args[1], fnSchemas, bindings, ctx.fnName, ctx.fnNode)
            : { fields: {}, graphql: null, schemaSources: [], contentType: '' };
          if (
            emitEndpointCandidate({
              method: 'POST',
              methodExplicit: false,
              urlEval: dlUrlEval,
              exprNode: args[0],
              explicitBase: calleeWrapperPrefix,
              extractionKind: 'direct-call',
              symbolName: ctx.fnName || '',
              description: getJsDoc(),
              queryParams: {},
              bodyParams: bodyInfo.fields,
              contentType: bodyInfo.contentType || '',
              schemaSources: bodyInfo.schemaSources
            })
          ) {
            return;
          }
        }
      }
      if (propName && FETCH_METHOD_PROPS.has(propName) && args.length >= 1) {
        // oazapfts / OpenAPI fetch helpers: `h.fetchJson(url, h.json({ method: 'POST', body: dto }))`, `h.fetchText(url, opts)`, `h.fetchBlob(url, opts)`
        const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
        if (urlEval) {
          let methodStr = 'GET';
          let methodExplicit = false;
          let bodyNode = null;
          let paramsNode = null;
          let headersNode = null;
          const { obj: initObj, contentType: helperCt } = unwrapOazapftsOptions(args[1]);
          if (initObj) {
            visitedConfigObjects.add(initObj);
            for (const prop of initObj.properties || []) {
              if (prop.type !== 'Property') continue;
              const k = getPropertyKeyName(prop.key);
              if (k === 'method') {
                const normM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams, fnStack));
                if (normM) {
                  methodStr = normM;
                  methodExplicit = true;
                }
              } else if (k === 'body' || k === 'data' || k === 'payload') bodyNode = prop.value;
              else if (k === 'params' || k === 'query') paramsNode = prop.value;
              else if (k === 'headers') headersNode = prop.value;
            }
          }
          if (!methodExplicit && !bodyNode) methodExplicit = true;
          else if (!methodExplicit && bodyNode) methodStr = 'POST';
          const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
          const bodyInfo = extractFromPayloadNode(bodyNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
          const ct = extractContentTypeFromHeadersNode(headersNode) || helperCt || bodyInfo.contentType || '';
          const schemaSources = [...new Set([...queryInfo.schemaSources, ...bodyInfo.schemaSources])];
          if (
            emitEndpointCandidate({
              method: methodStr,
              methodExplicit,
              urlEval,
              exprNode: args[0],
              explicitBase: calleeWrapperPrefix,
              extractionKind: 'direct-call',
              symbolName: ctx.fnName || '',
              description: getJsDoc(),
              operationName: bodyInfo.graphql?.operationName || '',
              graphqlType: bodyInfo.graphql?.graphqlType || '',
              graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
              queryParams: queryInfo.fields,
              bodyParams: bodyInfo.fields,
              contentType: ct,
              schemaSources,
              isRawFetch: !calleeWrapperPrefix
            })
          ) {
            return;
          }
        }
      }
      if (propName && HTTP_METHOD_PROPS.has(propName)) {
        const forcedMethod = propName === 'request' ? null : propName.toUpperCase();
        // Vben / Axios config object style: defHttp.get({ url: Api.List, params })
        if (args[0]?.type === 'ObjectExpression') {
          if (tryConfigObject(args[0], forcedMethod, forcedMethod ? 'direct-call' : 'wrapper-call')) return;
        }
        // Standard style: axios.post(url, data, config), axios.get(url, config), or Umi request(url, { method, params, data })
        const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
        if (urlEval) {
          let methodStr = forcedMethod || 'GET';
          let methodExplicit = Boolean(forcedMethod);
          let queryFields = {};
          let bodyInfo = { fields: {}, graphql: null, schemaSources: [], contentType: '' };
          let memberHeaderCt = '';
          const schemaSources = new Set();

          if (propName === 'request' && args[1]?.type === 'ObjectExpression') {
            visitedConfigObjects.add(args[1]);
            for (const prop of args[1].properties || []) {
              if (prop.type !== 'Property') continue;
              const k = getPropertyKeyName(prop.key);
              if (k === 'method') {
                const parsedM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams, fnStack));
                if (parsedM) {
                  methodStr = parsedM;
                  methodExplicit = true;
                }
              } else if (k === 'params' || k === 'query') {
                const qi = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
                queryFields = qi.fields;
                for (const s of qi.schemaSources) schemaSources.add(s);
              } else if (k === 'data' || k === 'body' || k === 'payload') {
                bodyInfo = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
                for (const s of bodyInfo.schemaSources) schemaSources.add(s);
                if (!methodExplicit) methodStr = 'POST';
              } else if (k === 'headers') {
                memberHeaderCt = extractContentTypeFromHeadersNode(prop.value) || memberHeaderCt;
              }
            }
          } else {
            const isBodyMethod = methodStr === 'POST' || methodStr === 'PUT' || methodStr === 'PATCH';
            bodyInfo = isBodyMethod
              ? extractFromPayloadNode(args[1], fnSchemas, bindings, ctx.fnName, ctx.fnNode)
              : { fields: {}, graphql: null, schemaSources: [], contentType: '' };
            for (const s of bodyInfo.schemaSources) schemaSources.add(s);
            const cfgNode = isBodyMethod ? args[2] : args[1];
            if (cfgNode?.type === 'ObjectExpression') {
              visitedConfigObjects.add(cfgNode);
              for (const prop of cfgNode.properties || []) {
                const pk = prop.type === 'Property' ? getPropertyKeyName(prop.key) : '';
                if (pk === 'params' || pk === 'query') {
                  const qi = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
                  queryFields = qi.fields;
                  for (const s of qi.schemaSources) schemaSources.add(s);
                } else if (pk === 'headers') {
                  memberHeaderCt = extractContentTypeFromHeadersNode(prop.value) || memberHeaderCt;
                }
              }
            }
          }

          if (
            emitEndpointCandidate({
              method: methodStr,
              methodExplicit,
              urlEval,
              exprNode: args[0],
              explicitBase: calleeWrapperPrefix,
              extractionKind: 'direct-call',
              symbolName: ctx.fnName || '',
              description: getJsDoc(),
              operationName: bodyInfo.graphql?.operationName || '',
              graphqlType: bodyInfo.graphql?.graphqlType || '',
              graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
              queryParams: queryFields,
              bodyParams: bodyInfo.fields,
              contentType: memberHeaderCt || bodyInfo.contentType || '',
              schemaSources: [...schemaSources]
            })
          ) {
            return;
          }
        }
      }
    }

    // Pattern 2.5: tRPC client procedures
    if (callee?.type === 'MemberExpression' && !callee.computed) {
      const terminal = getPropertyKeyName(callee.property);
      if (terminal && /^(useQuery|useMutation|query|mutate)$/.test(terminal)) {
        const chain = [];
        let cur = callee.object;
        while (cur?.type === 'MemberExpression' && !cur.computed) {
          const p = getPropertyKeyName(cur.property);
          if (p) chain.unshift(p);
          cur = cur.object;
        }
        if (cur?.type === 'Identifier' && /^(trpc|api|rpc)$/i.test(cur.name) && chain.length >= 2) {
          const procPath = chain.join('.');
          const isMutation = terminal === 'useMutation' || terminal === 'mutate';
          const inputInfo = extractFromPayloadNode(args[0], fnSchemas, bindings, ctx.fnName, ctx.fnNode);
          capabilities.push({
            method: isMutation ? 'POST' : 'GET',
            methodExplicit: true,
            url: `/api/trpc/${procPath}`,
            symbolName: chain[chain.length - 1],
            description: getJsDoc(),
            queryParams: isMutation ? {} : inputInfo.fields,
            bodyParams: isMutation ? inputInfo.fields : {},
            evidence: [evidenceTag],
            extractionKind: 'trpc-call',
            schemaSources: inputInfo.schemaSources,
            sourceFile: filename
          });
          return;
        }
      }
    }

    // Pattern 2.7: Known wrapper function called with string URL as arg 0: myRequest('/resource-ql', payload)
    if (calleeWrapperPrefix && args[0]?.type !== 'ObjectExpression') {
      const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams, true, fnStack);
      if (urlEval) {
        const bodyInfo = args[1]
          ? extractFromPayloadNode(args[1], fnSchemas, bindings, ctx.fnName, ctx.fnNode)
          : { fields: {}, graphql: null, schemaSources: [] };
        const methodStr = calleeWrapperPrefix.defaultMethod || (args[1] ? 'POST' : 'GET');
        if (
          emitEndpointCandidate({
            method: methodStr,
            methodExplicit: Boolean(calleeWrapperPrefix.defaultMethod),
            urlEval,
            exprNode: args[0],
            explicitBase: calleeWrapperPrefix,
            extractionKind: 'wrapper-call',
            symbolName: ctx.fnName || '',
            description: getJsDoc(),
            queryParams: methodStr === 'GET' ? bodyInfo.fields : {},
            bodyParams: methodStr === 'GET' ? {} : bodyInfo.fields,
            schemaSources: bodyInfo.schemaSources
          })
        ) {
          return;
        }
      }
    }

    // Pattern 3: Generic wrapped request helper — request({ url/path/api/endpoint, method, params, data }) or minified n({ ... })
    if (args[0]?.type === 'ObjectExpression') {
      tryConfigObject(args[0], null, 'wrapper-call');
    } else if (args[1]?.type === 'ObjectExpression') {
      // Sometimes config object is arg 1 (e.g. dispatch(client, { path: '/resource-ql', data: {...} }))
      tryConfigObject(args[1], null, 'wrapper-call');
    }
  };

  // Pass 2b: Standalone request descriptor object literals ({ path/url/api/endpoint: ..., data/body/payload/params/query/method: ... })
  // Runs in the SAME pre-order walk as Pass 2a (parent CallExpression always marks visitedConfigObjects before child ObjectExpression!)
  const visitPass2b = (node, ctx) => {
    if (node.type !== 'ObjectExpression') return;
    if (ctx.fnNode && wrapperFnNodes.has(ctx.fnNode)) return;
    if (visitedConfigObjects.has(node)) return;

    let urlNode = null;
    let urlKey = null;
    let methodNode = null;
    let paramsNode = null;
    let dataNode = null;
    let baseUrlNode = null;
    let hasRouterKey = false;
    let hasStrongRequestKey = false;

    for (const prop of node.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      if (!k) continue;
      if (ROUTER_ONLY_KEYS.has(k)) hasRouterKey = true;
      if (k === 'url' || k === 'endpoint') {
        urlNode = prop.value;
        urlKey = k;
      } else if ((k === 'path' || k === 'api' || k === 'uri') && !urlNode) {
        urlNode = prop.value;
        urlKey = k;
      } else if (k === 'method') {
        methodNode = prop.value;
        hasStrongRequestKey = true;
      } else if (k === 'params' || k === 'query') {
        paramsNode = prop.value;
        hasStrongRequestKey = true;
      } else if (k === 'data' || k === 'body' || k === 'payload') {
        dataNode = prop.value;
        hasStrongRequestKey = true;
      } else if (BASE_URL_PROP_KEYS.has(k)) {
        baseUrlNode = prop.value;
        hasStrongRequestKey = true;
      } else if (k === 'headers' || k === 'responseType' || k === 'withCredentials' || k === 'actions' || k === 'isInit') {
        hasStrongRequestKey = true;
      }
    }

    if (!urlNode || hasRouterKey || !hasStrongRequestKey) return;

    // Fast-path method & URL validation BEFORE walking the enclosing function for schema bindings!
    const fnStack = ctx.fnStack || [];
    let fnParams = null;
    const ensureFnParams = () => {
      if (fnParams === null) fnParams = getFnParamNames(ctx.fnNode);
      return fnParams;
    };

    let methodStr = null;
    let methodExplicit = false;
    if (methodNode) {
      const staticM = getStaticString(methodNode);
      const mVal = staticM !== null ? staticM : evalStringExpr(methodNode, 0, { n: 0 }, ensureFnParams(), fnStack);
      methodStr = normalizeMethod(mVal);
      if (!methodStr) return; // Reject invalid non-HTTP methods (e.g. method: "render")
      methodExplicit = true;
    } else {
      methodStr = dataNode ? 'POST' : 'GET';
      methodExplicit = false;
    }

    const urlEval = evalStringExprDetailed(urlNode, 0, { n: 0 }, ensureFnParams(), true, fnStack);
    if (!urlEval) return;

    const fnSchemas = inferRepoFnParamSchemas(ctx.fnNode);
    const bindings = collectFnBindings(ctx.fnNode, fnSchemas);

    let explicitBase = null;
    if (baseUrlNode) {
      const bEval = evalStringExprDetailed(baseUrlNode, 0, { n: 0 }, ensureFnParams(), true, fnStack);
      if (bEval?.value) {
        explicitBase = { prefix: bEval.value, dynamic: bEval.leadingDynamic || bEval.value.includes(':') };
      }
    }

    const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
    const bodyInfo = extractFromPayloadNode(dataNode, fnSchemas, bindings, ctx.fnName, ctx.fnNode);
    const schemaSources = [...new Set([...queryInfo.schemaSources, ...bodyInfo.schemaSources])];

    emitEndpointCandidate({
      method: methodStr,
      methodExplicit,
      urlEval,
      exprNode: urlNode,
      explicitBase,
      urlKey,
      extractionKind: 'object-literal',
      symbolName: ctx.fnName || '',
      description: '',
      operationName: bodyInfo.graphql?.operationName || '',
      graphqlType: bodyInfo.graphql?.graphqlType || '',
      graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
      queryParams: queryInfo.fields,
      bodyParams: bodyInfo.fields,
      schemaSources
    });
    visitedConfigObjects.add(node);
  };

  // Single type-dispatched walk fusing Pass 2a + Pass 2b + Permission Gates (skips Literals/Identifiers in O(1))
  walkAst(program, (node, ctx) => {
    const t = node.type;
    if (t === 'CallExpression') {
      visitPass2a(node, ctx);
      permGateCollector.visit(node, ctx);
    } else if (t === 'ObjectExpression') {
      visitPass2b(node, ctx);
      permGateCollector.visit(node, ctx);
    } else if (t === 'JSXOpeningElement' || t === 'VariableDeclarator' || (t === 'MemberExpression' && node.computed)) {
      permGateCollector.visit(node, ctx);
    }
  });

  // Pass 2c: Unused explicit API-prefixed string constants in API enum/object maps (incl. minified 1-2 char map names!)
  const seenResolvedUrls = new Set(capabilities.map((c) => c.url));
  const STRICT_VERSIONED_API_RE = /^\/(?:api\/v\d+|gateway|rest|rpc|trpc)\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.:/-]+$/i;
  for (const [objName, propMap] of objectConsts.entries()) {
    if (importedObjectNames.has(objName)) continue;
    const namedApiMap = /(?:api|url|endpoint|service|path)/i.test(objName);
    for (const [propKey, val] of propMap.entries()) {
      if (usedObjectConstKeys.has(`${objName}.${propKey}`)) continue;
      if (seenResolvedUrls.has(val)) continue;
      if (!KNOWN_API_PREFIX_RE.test(val) || !looksLikeApiUrl(val)) continue;
      if (!namedApiMap && !STRICT_VERSIONED_API_RE.test(val.split('?')[0])) continue;
      // Avoid emitting bare base prefixes (e.g. "/api/v1") as endpoints
      const segs = val.split('?')[0].split('/').filter(Boolean);
      if (segs.length < 3) continue;
      const constTokens = splitIdentifierWords(`${propKey} ${val}`);
      const looksWriteConst = constTokens.some((tok) => PASS2C_WRITE_TOKENS.has(tok));
      capabilities.push({
        method: looksWriteConst ? 'POST' : 'GET',
        methodExplicit: false,
        url: val,
        baseUrl: '',
        symbolName: propKey,
        description: '',
        queryParams: {},
        bodyParams: {},
        evidence: [evidenceTag],
        extractionKind: 'string-constant',
        schemaSources: [],
        sourceFile: filename
      });
    }
  }

  permissionGates.push(...permGateCollector.finalize());

  return {
    capabilities,
    unresolved,
    permissionGates,
    chunkImports: [...chunkImports],
    routes: [...routes],
    baseUrls: [...baseUrls],
    prefixHints,
    authHints: {
      detectedHeaders: [...detectedHeaders],
      usesCredentials,
      detectedTokenKeys: [...detectedTokenKeys]
    }
  };
}
