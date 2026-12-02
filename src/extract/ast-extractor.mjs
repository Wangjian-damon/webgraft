import { parseSync } from 'oxc-parser';
import { normalizeMethod } from '../ir/schema.mjs';

const HTTP_METHOD_PROPS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request']);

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
const PREFIX_VAR_NAME_RE = /(?:api|base|gateway|proxy|service|prefix|backend|server|host)/i;
const ENDPOINT_VAR_NOISE_RE = /(?:list|get|query|detail|create|add|update|edit|delete|del|remove|save|submit|login|logout|search|upload|export|import|info|page)/i;
const KNOWN_API_PREFIX_RE = /^\/(?:api|rest|rpc|trpc|gateway|open-?api|v\d+)(?:\/|$)|^\/[a-zA-Z0-9_-]+\/(?:api|gateway)(?:\/|$)/i;
const STATIC_ASSET_EXT_RE = /\.(css|scss|less|js|mjs|cjs|png|jpe?g|svg|gif|webp|woff2?|ttf|eot|ico|html?|map|mp4|mp3|pdf|wasm|md|txt|xml)$/i;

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

function unwrapExpr(node) {
  let cur = node;
  while (cur && typeof cur === 'object') {
    if (cur.type === 'ParenthesizedExpression' || cur.type === 'ChainExpression') {
      cur = cur.expression;
    } else if (cur.type === 'TSAsExpression' || cur.type === 'TSTypeAssertion' || cur.type === 'TSNonNullExpression') {
      cur = cur.expression;
    } else {
      break;
    }
  }
  return cur;
}

function unwrapCallee(node) {
  let cur = unwrapExpr(node);
  while (cur && cur.type === 'SequenceExpression' && Array.isArray(cur.expressions) && cur.expressions.length > 0) {
    cur = unwrapExpr(cur.expressions[cur.expressions.length - 1]);
  }
  return cur;
}

function getStaticString(rawNode) {
  const node = unwrapExpr(rawNode);
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && (!node.expressions || node.expressions.length === 0)) {
    return node.quasis?.[0]?.value?.cooked ?? node.quasis?.[0]?.value?.raw ?? null;
  }
  return null;
}

function getPropertyKeyName(prop) {
  if (!prop) return null;
  if (prop.type === 'Identifier') return prop.name;
  if (prop.type === 'Literal' && (typeof prop.value === 'string' || typeof prop.value === 'number')) {
    return String(prop.value);
  }
  return null;
}

function getCalleeName(callee) {
  if (!callee) return '';
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && !callee.computed) {
    const prop = getPropertyKeyName(callee.property);
    if (prop) return prop;
  }
  return '';
}

function getCalleeObjectName(callee) {
  if (!callee || callee.type !== 'MemberExpression' || callee.computed) return '';
  const obj = unwrapExpr(callee.object);
  if (obj?.type === 'Identifier') return obj.name;
  if (obj?.type === 'MemberExpression' && !obj.computed) {
    return getPropertyKeyName(obj.property) || '';
  }
  return '';
}

/**
 * Extract Webpack 4 / Webpack 5 / Rspack / Rsbuild runtime chunk maps such as:
 * - "static/js/" + ({"chunk-commons":"chunk-commons"}[c] || c) + "." + {"chunk-0b94":"9a9f8c25", ...}[c] + ".js"
 * - `static/js/async/${e}.${({483:"a1b2c3d4"})[e]}.js`
 * - "static/js/async/" + e + "." + (483 === e ? "a1b2c3d4" : "e5f6a7b8") + ".js"
 */
function extractWebpackChunkMaps(program) {
  const discovered = new Set();

  function flattenAdd(node, out = []) {
    const n = unwrapExpr(node);
    if (!n) return out;
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      flattenAdd(n.left, out);
      flattenAdd(n.right, out);
    } else {
      out.push(n);
    }
    return out;
  }

  function flattenTemplate(tplNode) {
    const parts = [];
    for (let i = 0; i < (tplNode.quasis || []).length; i++) {
      const cooked = tplNode.quasis[i]?.value?.cooked ?? tplNode.quasis[i]?.value?.raw ?? '';
      if (cooked) parts.push({ type: 'Literal', value: cooked });
      if (i < (tplNode.expressions || []).length) {
        parts.push(tplNode.expressions[i]);
      }
    }
    return parts;
  }

  function extractHexMap(objNode, allowSingle = false) {
    const o = unwrapExpr(objNode);
    if (!o || o.type !== 'ObjectExpression') return null;
    const map = new Map();
    let hexCount = 0;
    for (const prop of o.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      const v = getStaticString(prop.value);
      if (k !== null && v !== null) {
        map.set(k, v);
        if (/^[0-9a-f]{6,16}$/i.test(v)) hexCount += 1;
      }
    }
    if (map.size === 0) return null;
    if (map.size === 1) return allowSingle && hexCount === 1 ? map : null;
    return hexCount / map.size >= 0.7 ? map : null;
  }

  function extractNameMap(objNode) {
    const o = unwrapExpr(objNode);
    if (!o || o.type !== 'ObjectExpression') return null;
    const map = new Map();
    for (const prop of o.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      const v = getStaticString(prop.value);
      if (k !== null && v !== null) map.set(k, v);
    }
    return map.size > 0 ? map : null;
  }

  function extractConditionalMap(condNode, valueTest = null) {
    const map = new Map();
    let cur = unwrapExpr(condNode);
    let depth = 0;
    while (cur && cur.type === 'ConditionalExpression' && depth < 64) {
      depth += 1;
      const test = unwrapExpr(cur.test);
      if (test?.type === 'BinaryExpression' && (test.operator === '===' || test.operator === '==')) {
        const l = unwrapExpr(test.left);
        const r = unwrapExpr(test.right);
        let chunkKey = null;
        if (l?.type === 'Literal' && (typeof l.value === 'string' || typeof l.value === 'number')) {
          chunkKey = String(l.value);
        } else if (r?.type === 'Literal' && (typeof r.value === 'string' || typeof r.value === 'number')) {
          chunkKey = String(r.value);
        }
        const consVal = getStaticString(cur.consequent);
        if (chunkKey !== null && consVal !== null && (!valueTest || valueTest(consVal))) {
          map.set(chunkKey, consVal);
        }
      }
      cur = unwrapExpr(cur.alternate);
    }
    return map.size > 0 ? map : null;
  }

  function inspectChunkParts(parts) {
    if (parts.length < 3 || parts.length > 12) return;
    const suffix = getStaticString(parts[parts.length - 1]);
    if (!suffix || !/\.(?:async\.)?js$/i.test(suffix)) return;

    let prefix = '';
    for (let i = 0; i < parts.length - 1; i++) {
      const lit = getStaticString(parts[i]);
      if (lit && lit.endsWith('/')) {
        prefix = lit;
        break;
      }
    }
    const allowSingle = Boolean(prefix) || parts.some((p) => getStaticString(p) === '.');

    let hashMap = null;
    let nameMap = null;

    for (let i = 0; i < parts.length - 1; i++) {
      const p = unwrapExpr(parts[i]);
      if (!p) continue;
      if (p.type === 'MemberExpression' && p.computed) {
        const hm = extractHexMap(p.object, allowSingle);
        if (hm) {
          hashMap = hm;
        } else {
          const nm = extractNameMap(p.object);
          if (nm) nameMap = nm;
        }
      } else if (p.type === 'LogicalExpression' && p.operator === '||') {
        const left = unwrapExpr(p.left);
        if (left?.type === 'MemberExpression' && left.computed) {
          const nm = extractNameMap(left.object);
          if (nm) nameMap = nm;
        }
      } else if (p.type === 'ConditionalExpression') {
        const hm = extractConditionalMap(p, (v) => /^[0-9a-f]{6,16}$/i.test(v));
        if (hm) {
          hashMap = hm;
        } else {
          const nm = extractConditionalMap(p, (v) => /^[a-zA-Z0-9_.-]{1,80}$/.test(v));
          if (nm) nameMap = nm;
        }
      }
    }

    if (!hashMap) return;
    const hasDotBeforeHash = parts.some((p) => {
      const s = getStaticString(p);
      return s === '.' || (typeof s === 'string' && s.endsWith('.'));
    });
    const sep = hasDotBeforeHash ? '.' : '';
    for (const [chunkId, hash] of hashMap.entries()) {
      const resolvedName = nameMap?.get(chunkId) || chunkId;
      const urlPath = `${prefix}${resolvedName}${sep}${hash}${suffix}`;
      if (urlPath.length < 200) discovered.add(urlPath);
    }
  }

  walkAst(program, (node) => {
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      inspectChunkParts(flattenAdd(node));
    } else if (node.type === 'TemplateLiteral' && node.expressions?.length > 0) {
      inspectChunkParts(flattenTemplate(node));
    } else if (node.type === 'ConditionalExpression') {
      // Direct full-path ternary emitted by Webpack 5 / Rsbuild for 1-2 async chunks:
      // e === 483 ? "static/js/async/483.a1b2c3d4.js" : ...
      const fullMap = extractConditionalMap(
        node,
        (v) => /^(?:\.?\/)?(?:static\/js|js|chunks|assets)\/(?:async\/)?[a-zA-Z0-9_.-]+\.(?:async\.)?js$/i.test(v)
      );
      if (fullMap) {
        for (const urlPath of fullMap.values()) {
          if (urlPath.length < 200) discovered.add(urlPath);
        }
      }
    }
  });

  return [...discovered];
}

function parseGraphqlString(str) {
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

function tsTypeToSimple(node) {
  if (!node) return { type: 'unknown' };
  switch (node.type) {
    case 'TSStringKeyword':
      return { type: 'string' };
    case 'TSNumberKeyword':
      return { type: 'number' };
    case 'TSBooleanKeyword':
      return { type: 'boolean' };
    case 'TSUnionType': {
      const literals = [];
      for (const t of node.types || []) {
        if (t.type === 'TSLiteralType' && t.literal?.type === 'Literal') {
          literals.push(t.literal.value);
        }
      }
      if (literals.length > 0) return { type: typeof literals[0], enum: literals };
      return { type: 'string' };
    }
    case 'TSArrayType':
      return { type: 'array' };
    case 'TSTypeLiteral': {
      const fields = {};
      for (const member of node.members || []) {
        if (member.type === 'TSPropertySignature') {
          const name = getPropertyKeyName(member.key);
          if (name) {
            const inner = tsTypeToSimple(member.typeAnnotation?.typeAnnotation);
            fields[name] = {
              type: inner.type,
              required: !member.optional,
              enum: inner.enum
            };
          }
        }
      }
      return { type: 'object', fields };
    }
    case 'TSTypeReference':
      return { type: 'ref', refName: node.typeName?.name || '' };
    default:
      return { type: 'unknown' };
  }
}

function walkAst(node, visit, context = { fnName: '' }) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visit, context);
    return;
  }
  if (!node.type) return;

  let nextContext = context;
  if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration') {
    nextContext = { ...context, exportNode: node };
  } else if (node.type === 'FunctionDeclaration' && node.id?.name) {
    nextContext = { ...context, fnName: node.id.name, fnNode: node };
  } else if (
    node.type === 'VariableDeclarator' &&
    node.id?.type === 'Identifier' &&
    (node.init?.type === 'ArrowFunctionExpression' || node.init?.type === 'FunctionExpression')
  ) {
    nextContext = { ...context, fnName: node.id.name, fnNode: node.init, declNode: node };
  } else if (node.type === 'MethodDefinition' && node.key) {
    const keyName = getPropertyKeyName(node.key);
    if (keyName) nextContext = { ...context, fnName: keyName, fnNode: node.value, declNode: node };
  } else if (
    node.type === 'Property' &&
    (node.value?.type === 'ArrowFunctionExpression' || node.value?.type === 'FunctionExpression')
  ) {
    const keyName = getPropertyKeyName(node.key);
    if (keyName) nextContext = { ...context, fnName: keyName, fnNode: node.value, declNode: node };
  }

  visit(node, nextContext);

  for (const [k, v] of Object.entries(node)) {
    if (k === 'start' || k === 'end' || k === 'loc' || k === 'span') continue;
    if (v && typeof v === 'object') walkAst(v, visit, nextContext);
  }
}

function emptyExtractionResult() {
  return {
    capabilities: [],
    unresolved: [],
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

function isValidBasePrefix(str) {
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

function mergeFieldMaps(base = {}, incoming = {}) {
  const out = { ...base };
  for (const [k, v] of Object.entries(incoming || {})) {
    if (!k || k.length > 64) continue;
    const prev = out[k] || {};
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
    for (let i = 0; i < scripts.length; i++) {
      const sub = extractFromCode(scripts[i].code, `${filename}.script${i}${scripts[i].ext}`, options);
      merged.capabilities.push(...sub.capabilities);
      merged.unresolved.push(...sub.unresolved);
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

  let parsed;
  try {
    parsed = parseSync(filename, code, { sourceType: 'unambiguous' });
  } catch {
    return emptyExtractionResult();
  }

  const program = parsed.program;
  if (!program) return emptyExtractionResult();

  // Pass 1: Build lightweight intra-file constant / enum / TS interface / client / auth tables
  const stringConsts = new Map();
  const dynamicStringConsts = new Map(); // name -> { value, leadingDynamic }
  const objectConsts = new Map(); // name -> Map<prop, string>
  const tsInterfaces = new Map(); // InterfaceName -> { fieldName: { type, required, description, enum } }
  const baseUrls = new Set();
  const prefixHints = [];
  const clientBaseUrls = new Map(); // varName -> { prefix, dynamic }
  const wrapperPrefixes = new Map(); // fnName -> { prefix, dynamic, paramKey, defaultMethod, wrapperNode }
  const wrapperFnNodes = new WeakSet();
  const chunkImports = new Set();
  const routes = new Set();
  const gqlStrings = new Map(); // varName -> parsed GraphQL info
  const detectedHeaders = new Set();
  const detectedTokenKeys = new Set();
  let usesCredentials = false;
  const usedStringConsts = new Set();
  const usedObjectConstKeys = new Set();
  const fnCallSiteArgFields = new Map(); // fnName -> Array<fieldMap>

  const capabilities = [];
  const unresolved = [];

  function addPrefixHint(hint) {
    if (!hint?.prefix) return;
    const key = `${hint.prefix}|${Boolean(hint.dynamic)}|${hint.wrapperName || ''}`;
    if (!prefixHints.some((h) => `${h.prefix}|${Boolean(h.dynamic)}|${h.wrapperName || ''}` === key)) {
      prefixHints.push(hint);
    }
  }

  function evalStringExprDetailed(rawNode, depth = 0, paramCounter = { n: 0 }, fnParams = new Set(), trackUsage = true) {
    const node = unwrapExpr(rawNode);
    if (!node || depth > 8) return null;
    if (node.type === 'Literal' && typeof node.value === 'string') {
      return { value: node.value, leadingDynamic: false };
    }
    if (node.type === 'Identifier') {
      if (!fnParams.has(node.name) && stringConsts.has(node.name)) {
        if (trackUsage) usedStringConsts.add(node.name);
        return { value: stringConsts.get(node.name), leadingDynamic: false };
      }
      if (!fnParams.has(node.name) && dynamicStringConsts.has(node.name)) {
        if (trackUsage) usedStringConsts.add(node.name);
        return { ...dynamicStringConsts.get(node.name) };
      }
      const name = node.name !== 'id' && /^[a-z]{1,2}$/.test(node.name) ? `param${paramCounter.n++}` : node.name;
      return { value: `:${name}`, leadingDynamic: true };
    }
    if (node.type === 'MemberExpression' && !node.computed) {
      const objName = node.object?.type === 'Identifier' ? node.object.name : null;
      const propName = getPropertyKeyName(node.property);
      if (objName && propName && !fnParams.has(objName) && objectConsts.has(objName)) {
        const val = objectConsts.get(objName).get(propName);
        if (typeof val === 'string') {
          if (trackUsage) usedObjectConstKeys.add(`${objName}.${propName}`);
          return { value: val, leadingDynamic: false };
        }
      }
      if (propName && propName.length > 1) return { value: `:${propName}`, leadingDynamic: true };
      return { value: `:param${paramCounter.n++}`, leadingDynamic: true };
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = evalStringExprDetailed(node.left, depth + 1, paramCounter, fnParams, trackUsage);
      const right = evalStringExprDetailed(node.right, depth + 1, paramCounter, fnParams, trackUsage);
      if (left !== null && right !== null) {
        const leadingDynamic =
          left.leadingDynamic || ((left.value === '' || left.value === '/') && right.leadingDynamic);
        return { value: `${left.value}${right.value}`, leadingDynamic };
      }
      return null;
    }
    if (node.type === 'TemplateLiteral') {
      let acc = '';
      let leadingDynamic = false;
      const q0 = node.quasis[0]?.value?.cooked ?? node.quasis[0]?.value?.raw ?? '';
      for (let i = 0; i < node.quasis.length; i++) {
        acc += node.quasis[i].value?.cooked ?? node.quasis[i].value?.raw ?? '';
        if (i < node.expressions.length) {
          const expr = unwrapExpr(node.expressions[i]);
          const evaled = evalStringExprDetailed(expr, depth + 1, paramCounter, fnParams, trackUsage);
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
      return { value: acc, leadingDynamic };
    }
    return null;
  }

  function evalStringExpr(rawNode, depth = 0, paramCounter = { n: 0 }, fnParams = new Set()) {
    return evalStringExprDetailed(rawNode, depth, paramCounter, fnParams)?.value ?? null;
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
    const m = s.match(/^\/?:[a-zA-Z_][a-zA-Z0-9_]*(\/[a-zA-Z0-9_.:/-]+(?:\?.*)?)$/);
    if (!m) return false;
    const tail = m[1];
    if (!looksLikeApiUrl(tail)) return false;
    // Avoid non-HTTP zip/map .get(dir + '/Workbook') false positives: require multi-segment tail or explicit query/api prefix
    const tailSegs = tail.split('?')[0].split('/').filter(Boolean);
    return tailSegs.length >= 2 || tail.includes('?') || KNOWN_API_PREFIX_RE.test(tail);
  }

  function extractObjectFields(objNode, localObjects = null, fnSchemas = null, depth = 0) {
    const fields = {};
    if (!objNode || objNode.type !== 'ObjectExpression' || depth > 3) return fields;
    for (const prop of objNode.properties || []) {
      if (prop.type === 'SpreadElement') {
        const arg = unwrapExpr(prop.argument);
        if (arg?.type === 'Identifier') {
          if (localObjects?.has(arg.name)) {
            Object.assign(fields, mergeFieldMaps(fields, localObjects.get(arg.name)));
          } else if (fnSchemas?.[arg.name]?.kind === 'object') {
            Object.assign(fields, mergeFieldMaps(fields, fnSchemas[arg.name].fields));
          }
        } else if (arg?.type === 'ObjectExpression') {
          Object.assign(fields, mergeFieldMaps(fields, extractObjectFields(arg, localObjects, fnSchemas, depth + 1)));
        }
        continue;
      }
      if (prop.type !== 'Property') continue;
      const key = getPropertyKeyName(prop.key);
      if (!key) continue;
      const valNode = unwrapExpr(prop.value);
      let type = 'string';
      let example;
      if (valNode?.type === 'Literal') {
        type = valNode.value === null ? 'string' : typeof valNode.value;
        example = valNode.value;
      } else if (valNode?.type === 'ArrayExpression') {
        type = 'array';
      } else if (valNode?.type === 'ObjectExpression') {
        type = 'object';
      } else if (valNode?.type === 'Identifier' && fnSchemas?.[valNode.name]?.kind === 'scalar') {
        type = fnSchemas[valNode.name].meta.type || 'string';
      }
      fields[key] = { type, required: false, example };
    }
    return fields;
  }

  // Pass 0: Extract Webpack 4/5 runtime chunk hash maps
  for (const wpChunk of extractWebpackChunkMaps(program)) {
    chunkImports.add(wpChunk);
  }

  const composedVarNodes = [];
  const clientCreateNodes = [];

  // Pass 1 walk: constants, enums, TS interfaces, lazy chunks, baseURLs, static auth hints
  walkAst(program, (node) => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const name = node.id.name;
      const init = unwrapExpr(node.init);
      const isShortMinified = name.length <= 2;
      const shouldStoreStr = (val) =>
        !isShortMinified || val.startsWith('/') || /^https?:\/\//i.test(val) || /^(GET|POST|PUT|PATCH|DELETE)$/i.test(val);

      if (init?.type === 'Literal' && typeof init.value === 'string') {
        const val = init.value;
        if (shouldStoreStr(val)) stringConsts.set(name, val);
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
        if (shouldStoreStr(val)) stringConsts.set(name, val);
        const gql = parseGraphqlString(val);
        if (gql) gqlStrings.set(name, gql);
        if (isValidBasePrefix(val) && PREFIX_VAR_NAME_RE.test(name) && !ENDPOINT_VAR_NOISE_RE.test(name)) {
          baseUrls.add(val);
          addPrefixHint({ prefix: val, dynamic: false, source: `const:${name}` });
        }
      } else if (init?.type === 'BinaryExpression' && init.operator === '+') {
        composedVarNodes.push({ name, init });
      } else if (init?.type === 'TemplateLiteral' && init.expressions.length > 0) {
        composedVarNodes.push({ name, init });
      } else if (init?.type === 'CallExpression' || init?.type === 'NewExpression') {
        clientCreateNodes.push({ name, init });
      } else if (init?.type === 'ObjectExpression') {
        const map = new Map();
        for (const prop of init.properties || []) {
          if (prop.type !== 'Property') continue;
          const k = getPropertyKeyName(prop.key);
          if (!k) continue;
          const sval = getStaticString(prop.value);
          if (sval !== null) map.set(k, sval);
        }
        if (map.size > 0) objectConsts.set(name, map);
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
        objectConsts.get(objName).set(propName, node.right.value);
      }
    }

    // TypeScript Enum declaration (in --repo mode)
    if (node.type === 'TSEnumDeclaration' && node.id?.name) {
      const map = new Map();
      for (const member of node.members || []) {
        const k = getPropertyKeyName(member.id);
        if (k && member.initializer?.type === 'Literal' && typeof member.initializer.value === 'string') {
          map.set(k, member.initializer.value);
        }
      }
      if (map.size > 0) objectConsts.set(node.id.name, map);
    }

    // TypeScript Interface declarations (for rich --repo schema inference)
    if (node.type === 'TSInterfaceDeclaration' && node.id?.name) {
      const fields = {};
      for (const member of node.body?.body || []) {
        if (member.type === 'TSPropertySignature') {
          const propName = getPropertyKeyName(member.key);
          if (propName) {
            const t = tsTypeToSimple(member.typeAnnotation?.typeAnnotation);
            fields[propName] = {
              type: t.type,
              required: !member.optional,
              enum: t.enum,
              description: extractLeadingJsDoc(code, member.start)
            };
          }
        }
      }
      tsInterfaces.set(node.id.name, fields);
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

    // Vite __vite__mapDeps / preload arrays
    if (node.type === 'ArrayExpression') {
      for (const el of node.elements || []) {
        if (
          el?.type === 'Literal' &&
          typeof el.value === 'string' &&
          /^(?:\.?\/)?(?:assets|js|jse|chunks|static\/js)\/[^"']+\.(js|mjs)$/i.test(el.value)
        ) {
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

  // Pass 1b: Resolve composed string constants (e.g. const API = BASE + '/v1' or const PREFIX = `/${proxy}/api/v1`)
  for (const { name, init } of composedVarNodes) {
    const res = evalStringExprDetailed(init, 0, { n: 0 }, new Set(), false);
    if (!res || !res.value || res.value.length > 180) continue;
    if (!res.leadingDynamic && !res.value.includes(':')) {
      stringConsts.set(name, res.value);
      if (isValidBasePrefix(res.value) && PREFIX_VAR_NAME_RE.test(name) && !ENDPOINT_VAR_NOISE_RE.test(name)) {
        baseUrls.add(res.value);
        addPrefixHint({ prefix: res.value, dynamic: false, source: `const:${name}` });
      }
    } else if (res.leadingDynamic && looksLikeDynamicApiUrl(res.value)) {
      dynamicStringConsts.set(name, res);
      addPrefixHint({ prefix: res.value, dynamic: true, source: `const:${name}` });
    }
  }

  // Pass 1c: Track HTTP client instances created with baseURL (e.g. const api = axios.create({ baseURL: '/api/v1' }))
  for (const { name, init } of clientCreateNodes) {
    const callee = unwrapCallee(init.callee);
    const calleeName = getCalleeName(callee);
    if (!/^(create|createRequest|createHttp|createClient|HttpClient|Axios)$/i.test(calleeName)) continue;
    const cfgObj = unwrapExpr(init.arguments?.[0]);
    if (cfgObj?.type !== 'ObjectExpression') continue;
    for (const prop of cfgObj.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      if (!k || !BASE_URL_PROP_KEYS.has(k)) continue;
      const evaled = evalStringExprDetailed(prop.value, 0, { n: 0 }, new Set(), false);
      if (!evaled || !evaled.value) continue;
      const isDyn = evaled.leadingDynamic || evaled.value.includes(':');
      if (!isDyn && isValidBasePrefix(evaled.value)) {
        clientBaseUrls.set(name, { prefix: evaled.value, dynamic: false });
        baseUrls.add(evaled.value);
        addPrefixHint({ prefix: evaled.value, dynamic: false, wrapperName: name, source: `client:${name}` });
      } else if (isDyn && (looksLikeDynamicApiUrl(evaled.value) || /^\/?:[a-zA-Z_][a-zA-Z0-9_]*\/[a-zA-Z0-9_/-]+$/.test(evaled.value))) {
        clientBaseUrls.set(name, { prefix: evaled.value, dynamic: true });
        addPrefixHint({ prefix: evaled.value, dynamic: true, wrapperName: name, source: `client:${name}` });
      }
    }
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

  function inspectWrapperFunction(fnName, fnNode) {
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
    walkAst(fnNode.body, (inner) => {
      if (inner.type === 'VariableDeclarator' && inner.id?.type === 'Identifier' && inner.init) {
        localVarExprs.set(inner.id.name, inner.init);
      }
    });

    let detected = null;
    walkAst(fnNode.body, (inner) => {
      if (detected || inner.type !== 'CallExpression') return;
      const c = unwrapCallee(inner.callee);
      const args = inner.arguments || [];
      if (args.length === 0) return;

      const isHttpLikeCall =
        (c?.type === 'Identifier' && (c.name === 'fetch' || c.name === 'axios' || clientBaseUrls.has(c.name) || KNOWN_HTTP_CALLEE_RE.test(c.name))) ||
        (c?.type === 'MemberExpression' && !c.computed && HTTP_METHOD_PROPS.has((getPropertyKeyName(c.property) || '').toLowerCase()));

      if (!isHttpLikeCall) return;

      let candidatePrefix = null;
      let defaultMethod = null;

      if (c?.type === 'MemberExpression' && !c.computed) {
        const pm = (getPropertyKeyName(c.property) || '').toLowerCase();
        if (pm !== 'request' && HTTP_METHOD_PROPS.has(pm)) defaultMethod = pm.toUpperCase();
        const objName = getCalleeObjectName(c);
        if (objName && clientBaseUrls.has(objName)) {
          candidatePrefix = { ...clientBaseUrls.get(objName), paramKey: null };
        }
      }

      const arg0 = unwrapExpr(args[0]);
      if (arg0?.type === 'ObjectExpression') {
        for (const prop of arg0.properties || []) {
          if (prop.type !== 'Property') continue;
          const k = getPropertyKeyName(prop.key);
          if (k === 'url' || k === 'path' || k === 'endpoint') {
            const p = extractPrefixFromWrapperUrlExpr(prop.value, paramNames, localVarExprs);
            if (p) candidatePrefix = p;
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
        const p = extractPrefixFromWrapperUrlExpr(arg0, paramNames, localVarExprs);
        if (p) candidatePrefix = p;
      }

      if (candidatePrefix && candidatePrefix.prefix) {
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
    });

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

  walkAst(program, (node) => {
    if (node.type === 'FunctionDeclaration' && node.id?.name) {
      inspectWrapperFunction(node.id.name, node);
    } else if (
      node.type === 'VariableDeclarator' &&
      node.id?.type === 'Identifier' &&
      (node.init?.type === 'ArrowFunctionExpression' || node.init?.type === 'FunctionExpression')
    ) {
      inspectWrapperFunction(node.id.name, node.init);
    } else if (node.type === 'MethodDefinition' && node.key && node.value) {
      const k = getPropertyKeyName(node.key);
      if (k) inspectWrapperFunction(k, node.value);
    }
  });

  // Pass 1e: Collect intra-file call-site argument object shapes (for P1-2 wrapper parameter tracing)
  walkAst(program, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = unwrapCallee(node.callee);
    const name = getCalleeName(callee);
    if (!name || name.length < 2) return;
    const args = node.arguments || [];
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
  });

  // Helper: inspect TS parameter annotations on the enclosing function (in --repo mode)
  function inferRepoFnParamSchemas(fnNode) {
    const out = {};
    if (!fnNode || !Array.isArray(fnNode.params)) return out;
    for (const p of fnNode.params) {
      const name = p.type === 'Identifier' ? p.name : p.left?.type === 'Identifier' ? p.left.name : null;
      const ann = p.typeAnnotation?.typeAnnotation || p.left?.typeAnnotation?.typeAnnotation;
      if (!name || !ann) continue;
      const simple = tsTypeToSimple(ann);
      if (simple.type === 'ref' && tsInterfaces.has(simple.refName)) {
        out[name] = { kind: 'object', fields: tsInterfaces.get(simple.refName), source: 'repo-ts' };
      } else if (simple.type === 'object' && simple.fields) {
        out[name] = { kind: 'object', fields: simple.fields, source: 'repo-ts' };
      } else {
        out[name] = { kind: 'scalar', meta: { type: simple.type, enum: simple.enum, required: !p.optional }, source: 'repo-ts' };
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

    (fnNode.params || []).forEach((p, idx) => {
      if (p.type === 'Identifier') {
        paramIndexByName.set(p.name, idx);
      } else if (p.type === 'AssignmentPattern' && p.left?.type === 'Identifier') {
        paramIndexByName.set(p.left.name, idx);
      } else if (p.type === 'ObjectPattern') {
        const fields = {};
        for (const prop of p.properties || []) {
          if (prop.type === 'Property') {
            const k = getPropertyKeyName(prop.key);
            if (k) fields[k] = { type: 'string', required: false };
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

    const result = { localObjects, localContentTypes, paramFields, paramIndexByName };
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

  function extractFromPayloadNode(rawPayloadNode, fnSchemas, bindings, fnName = '') {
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
      const sub = extractFromPayloadNode(payloadNode.arguments[0], fnSchemas, bindings, fnName);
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
      const sub = extractFromPayloadNode(payloadNode.arguments[0], fnSchemas, bindings, fnName);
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
        const sub = extractFromPayloadNode(a, fnSchemas, bindings, fnName);
        merged = mergeFieldMaps(merged, sub.fields);
        for (const s of sub.schemaSources) sources.add(s);
      }
      return { fields: merged, graphql: null, schemaSources: [...sources], contentType: '' };
    }

    // new URLSearchParams({ ... })
    if (payloadNode.type === 'NewExpression' && payloadNode.callee?.type === 'Identifier' && payloadNode.callee.name === 'URLSearchParams') {
      const sub = extractFromPayloadNode(payloadNode.arguments?.[0], fnSchemas, bindings, fnName);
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
      if (fnName && bindings?.paramIndexByName?.has(idName)) {
        const pIdx = bindings.paramIndexByName.get(idName);
        const callSiteFields = fnCallSiteArgFields.get(fnName)?.[pIdx];
        if (callSiteFields && Object.keys(callSiteFields).length > 0) {
          fields = mergeFieldMaps(fields, callSiteFields);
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
          } else if (prop.value?.type === 'Identifier' && gqlStrings.has(prop.value.name)) {
            gqlParsed = gqlStrings.get(prop.value.name);
          }
        }
        if (k === 'variables') {
          variablesNode = prop.value;
        }
      }
      if (opName || gqlParsed) {
        const varFields = {
          ...(gqlParsed?.variables || {}),
          ...(variablesNode?.type === 'ObjectExpression'
            ? extractObjectFields(variablesNode, bindings?.localObjects, fnSchemas)
            : {})
        };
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
    contentType = ''
  }) {
    if (!urlEval || !urlEval.value) return false;
    const rawUrl = urlEval.value.trim();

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
        reason: `Dynamic prefix "${explicitBase.prefix}" from request wrapper could not be statically resolved`,
        symbolName,
        description,
        queryParams,
        bodyParams,
        headers,
        evidence: [evidenceTag],
        extractionKind,
        urlKey,
        schemaSources,
        sourceFile: filename
      });
      return true;
    }

    // Case 2: Direct dynamic leading prefix in URL expression (e.g. `${proxy}/api/v1/resource-ql` or `/${proxy}/api/v1/resource-ql`)
    if (urlEval.leadingDynamic) {
      if (!looksLikeDynamicApiUrl(rawUrl)) return false;
      const m = rawUrl.match(/^(\/?:[a-zA-Z_][a-zA-Z0-9_]*)(\/.*)$/);
      const prefixSeg = m ? m[1] : '';
      const staticTail = m ? m[2] : rawUrl;
      unresolved.push({
        method,
        methodExplicit,
        rawPath: staticTail,
        pathTemplate: rawUrl.startsWith('/') ? rawUrl : `/${rawUrl}`,
        prefixTemplate: prefixSeg,
        unresolvedPrefix: true,
        reason: `Dynamic leading prefix "${prefixSeg}" could not be statically resolved`,
        symbolName,
        description,
        queryParams,
        bodyParams,
        headers,
        evidence: [evidenceTag],
        extractionKind,
        urlKey,
        schemaSources,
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
      queryParams,
      bodyParams,
      headers,
      contentType: contentType || undefined,
      evidence: [evidenceTag],
      extractionKind,
      urlKey,
      schemaSources,
      sourceFile: filename
    });
    return true;
  }

  // Pass 2: Extract API capability candidates from CallExpressions
  const visitedConfigObjects = new WeakSet();

  walkAst(program, (node, ctx) => {
    // Do not emit the request wrapper's own internal forwarding call as a fake capability
    if (ctx.fnNode && wrapperFnNodes.has(ctx.fnNode)) return;
    if (node.type !== 'CallExpression') return;
    const args = node.arguments || [];
    if (args.length === 0) return;

    const fnSchemas = inferRepoFnParamSchemas(ctx.fnNode);
    const bindings = collectFnBindings(ctx.fnNode, fnSchemas);
    const fnParams = new Set();
    for (const p of ctx.fnNode?.params || []) {
      const pn = p.type === 'Identifier' ? p.name : p.left?.type === 'Identifier' ? p.left.name : null;
      if (pn) fnParams.add(pn);
    }
    const jsDoc =
      extractLeadingJsDoc(code, ctx.exportNode?.start) ||
      extractLeadingJsDoc(code, ctx.fnNode?.start) ||
      extractLeadingJsDoc(code, ctx.declNode?.start) ||
      extractLeadingJsDoc(code, node.start);

    const callee = unwrapCallee(node.callee);
    const calleeName = getCalleeName(callee);
    const calleeObjName = getCalleeObjectName(callee);
    const calleeWrapperPrefix =
      (calleeName && wrapperPrefixes.get(calleeName)) ||
      (calleeObjName && clientBaseUrls.get(calleeObjName)) ||
      (callee?.type === 'Identifier' && clientBaseUrls.get(callee.name)) ||
      null;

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

      for (const prop of obj.properties || []) {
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

      const urlEval = evalStringExprDetailed(urlNode, 0, { n: 0 }, fnParams);
      if (!urlEval) return false;

      let methodStr = forcedMethod;
      let methodExplicit = Boolean(forcedMethod);
      if (!methodStr && methodNode) {
        const mVal = evalStringExpr(methodNode, 0, { n: 0 }, fnParams);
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
        const bEval = evalStringExprDetailed(baseUrlNode, 0, { n: 0 }, fnParams);
        if (bEval?.value) {
          explicitBase = { prefix: bEval.value, dynamic: bEval.leadingDynamic || bEval.value.includes(':') };
        }
      }

      const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas, bindings, ctx.fnName);
      const bodyInfo = extractFromPayloadNode(dataNode, fnSchemas, bindings, ctx.fnName);
      const headerContentType = extractContentTypeFromHeadersNode(headersNode);
      const schemaSources = [...new Set([...queryInfo.schemaSources, ...bodyInfo.schemaSources])];

      const emitted = emitEndpointCandidate({
        method: methodStr,
        methodExplicit,
        urlEval,
        explicitBase,
        urlKey,
        extractionKind,
        symbolName: ctx.fnName || '',
        description: jsDoc,
        operationName: bodyInfo.graphql?.operationName || '',
        graphqlType: bodyInfo.graphql?.graphqlType || '',
        graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
        queryParams: queryInfo.fields,
        bodyParams: bodyInfo.fields,
        contentType: headerContentType || bodyInfo.contentType || '',
        schemaSources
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
      const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams);
      if (urlEval) {
        let methodStr = 'GET';
        let methodExplicit = false;
        let bodyNode = null;
        let fetchHeadersNode = null;
        if (args[1]?.type === 'ObjectExpression') {
          visitedConfigObjects.add(args[1]);
          for (const prop of args[1].properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k === 'method') {
              const normM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams));
              if (normM) {
                methodStr = normM;
                methodExplicit = true;
              }
            } else if (k === 'body') bodyNode = prop.value;
            else if (k === 'headers') fetchHeadersNode = prop.value;
          }
        }
        if (!methodExplicit && !bodyNode) methodExplicit = true; // fetch(url) is definitively GET
        const bodyInfo = extractFromPayloadNode(bodyNode, fnSchemas, bindings, ctx.fnName);
        const fetchCt = extractContentTypeFromHeadersNode(fetchHeadersNode) || bodyInfo.contentType || '';
        if (
          emitEndpointCandidate({
            method: methodStr,
            methodExplicit,
            urlEval,
            explicitBase: null,
            extractionKind: 'direct-call',
            symbolName: ctx.fnName || '',
            description: jsDoc,
            operationName: bodyInfo.graphql?.operationName || '',
            graphqlType: bodyInfo.graphql?.graphqlType || '',
            graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
            queryParams: {},
            bodyParams: bodyInfo.fields,
            contentType: fetchCt,
            schemaSources: bodyInfo.schemaSources
          })
        ) {
          return;
        }
      }
    }

    // Pattern 2: member HTTP methods — axios.get(url, cfg), this.http.post(url, body), defHttp.get({ url, params }), (0, eF.request)(url, opts)
    if (callee?.type === 'MemberExpression' && !callee.computed) {
      const propName = getPropertyKeyName(callee.property)?.toLowerCase();
      if (propName && HTTP_METHOD_PROPS.has(propName)) {
        const forcedMethod = propName === 'request' ? null : propName.toUpperCase();
        // Vben / Axios config object style: defHttp.get({ url: Api.List, params })
        if (args[0]?.type === 'ObjectExpression') {
          if (tryConfigObject(args[0], forcedMethod, forcedMethod ? 'direct-call' : 'wrapper-call')) return;
        }
        // Standard style: axios.post(url, data, config), axios.get(url, config), or Umi request(url, { method, params, data })
        const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams);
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
                const parsedM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams));
                if (parsedM) {
                  methodStr = parsedM;
                  methodExplicit = true;
                }
              } else if (k === 'params' || k === 'query') {
                const qi = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName);
                queryFields = qi.fields;
                for (const s of qi.schemaSources) schemaSources.add(s);
              } else if (k === 'data' || k === 'body' || k === 'payload') {
                bodyInfo = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName);
                for (const s of bodyInfo.schemaSources) schemaSources.add(s);
                if (!methodExplicit) methodStr = 'POST';
              } else if (k === 'headers') {
                memberHeaderCt = extractContentTypeFromHeadersNode(prop.value) || memberHeaderCt;
              }
            }
          } else {
            const isBodyMethod = methodStr === 'POST' || methodStr === 'PUT' || methodStr === 'PATCH';
            bodyInfo = isBodyMethod
              ? extractFromPayloadNode(args[1], fnSchemas, bindings, ctx.fnName)
              : { fields: {}, graphql: null, schemaSources: [], contentType: '' };
            for (const s of bodyInfo.schemaSources) schemaSources.add(s);
            const cfgNode = isBodyMethod ? args[2] : args[1];
            if (cfgNode?.type === 'ObjectExpression') {
              visitedConfigObjects.add(cfgNode);
              for (const prop of cfgNode.properties || []) {
                const pk = prop.type === 'Property' ? getPropertyKeyName(prop.key) : '';
                if (pk === 'params' || pk === 'query') {
                  const qi = extractFromPayloadNode(prop.value, fnSchemas, bindings, ctx.fnName);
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
              explicitBase: calleeWrapperPrefix,
              extractionKind: 'direct-call',
              symbolName: ctx.fnName || '',
              description: jsDoc,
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
          const inputInfo = extractFromPayloadNode(args[0], fnSchemas, bindings, ctx.fnName);
          capabilities.push({
            method: isMutation ? 'POST' : 'GET',
            methodExplicit: true,
            url: `/api/trpc/${procPath}`,
            symbolName: chain[chain.length - 1],
            description: jsDoc,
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
      const urlEval = evalStringExprDetailed(args[0], 0, { n: 0 }, fnParams);
      if (urlEval) {
        const bodyInfo = args[1] ? extractFromPayloadNode(args[1], fnSchemas, bindings, ctx.fnName) : { fields: {}, graphql: null, schemaSources: [] };
        const methodStr = calleeWrapperPrefix.defaultMethod || (args[1] ? 'POST' : 'GET');
        if (
          emitEndpointCandidate({
            method: methodStr,
            methodExplicit: Boolean(calleeWrapperPrefix.defaultMethod),
            urlEval,
            explicitBase: calleeWrapperPrefix,
            extractionKind: 'wrapper-call',
            symbolName: ctx.fnName || '',
            description: jsDoc,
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
  });

  // Pass 2b: Standalone request descriptor object literals ({ path/url/api/endpoint: ..., data/body/payload/params/query/method: ... })
  // Catches objects defined in variables, arrays, or return statements outside direct HTTP call arg[0]!
  walkAst(program, (node, ctx) => {
    if (ctx.fnNode && wrapperFnNodes.has(ctx.fnNode)) return;
    if (node.type !== 'ObjectExpression') return;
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

    const fnSchemas = inferRepoFnParamSchemas(ctx.fnNode);
    const bindings = collectFnBindings(ctx.fnNode, fnSchemas);
    const fnParams = new Set();
    for (const p of ctx.fnNode?.params || []) {
      const pn = p.type === 'Identifier' ? p.name : p.left?.type === 'Identifier' ? p.left.name : null;
      if (pn) fnParams.add(pn);
    }

    let methodStr = null;
    let methodExplicit = false;
    if (methodNode) {
      const mVal = evalStringExpr(methodNode, 0, { n: 0 }, fnParams);
      methodStr = normalizeMethod(mVal);
      if (!methodStr) return; // Reject invalid non-HTTP methods (e.g. method: "render")
      methodExplicit = true;
    } else {
      methodStr = dataNode ? 'POST' : 'GET';
      methodExplicit = false;
    }

    const urlEval = evalStringExprDetailed(urlNode, 0, { n: 0 }, fnParams);
    if (!urlEval) return;

    let explicitBase = null;
    if (baseUrlNode) {
      const bEval = evalStringExprDetailed(baseUrlNode, 0, { n: 0 }, fnParams);
      if (bEval?.value) {
        explicitBase = { prefix: bEval.value, dynamic: bEval.leadingDynamic || bEval.value.includes(':') };
      }
    }

    const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas, bindings, ctx.fnName);
    const bodyInfo = extractFromPayloadNode(dataNode, fnSchemas, bindings, ctx.fnName);
    const schemaSources = [...new Set([...queryInfo.schemaSources, ...bodyInfo.schemaSources])];

    emitEndpointCandidate({
      method: methodStr,
      methodExplicit,
      urlEval,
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
  });

  // Pass 2c: Unused explicit API-prefixed string constants in API enum/object maps (incl. minified 1-2 char map names!)
  const seenResolvedUrls = new Set(capabilities.map((c) => c.url));
  const STRICT_VERSIONED_API_RE = /^\/(?:api\/v\d+|gateway|rest|rpc|trpc)\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_.:/-]+$/i;
  for (const [objName, propMap] of objectConsts.entries()) {
    const namedApiMap = /(?:api|url|endpoint|service|path)/i.test(objName);
    for (const [propKey, val] of propMap.entries()) {
      if (usedObjectConstKeys.has(`${objName}.${propKey}`)) continue;
      if (seenResolvedUrls.has(val)) continue;
      if (!KNOWN_API_PREFIX_RE.test(val) || !looksLikeApiUrl(val)) continue;
      if (!namedApiMap && !STRICT_VERSIONED_API_RE.test(val.split('?')[0])) continue;
      // Avoid emitting bare base prefixes (e.g. "/api/v1") as endpoints
      const segs = val.split('?')[0].split('/').filter(Boolean);
      if (segs.length < 3) continue;
      capabilities.push({
        method: /(create|add|update|edit|save|delete|del|remove|submit|approve|reject|set|post|start|stop|send|login|logout|reset)/i.test(
          `${propKey} ${val}`
        )
          ? 'POST'
          : 'GET',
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

  return {
    capabilities,
    unresolved,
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
