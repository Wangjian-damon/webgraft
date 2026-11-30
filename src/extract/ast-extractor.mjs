import { parseSync } from 'oxc-parser';
import { normalizeMethod } from '../ir/schema.mjs';

const HTTP_METHOD_PROPS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request']);

const IGNORED_EXTERNAL_HOSTS =
  /^https?:\/\/(www\.)?(w3\.org|echarts\.apache\.org|github\.com|npmjs\.com|mozilla\.org|developer\.mozilla\.org|reactjs\.org|vuejs\.org|fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com|schema\.org)/i;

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

/**
 * Extract Webpack 4 / Webpack 5 runtime chunk maps such as:
 * "static/js/" + ({"chunk-commons":"chunk-commons"}[c] || c) + "." + {"chunk-0b94":"9a9f8c25", ...}[c] + ".js"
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

  function extractHexMap(objNode) {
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
    return map.size >= 2 && hexCount / map.size >= 0.7 ? map : null;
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

  walkAst(program, (node) => {
    if (node.type !== 'BinaryExpression' || node.operator !== '+') return;
    const parts = flattenAdd(node);
    if (parts.length < 3 || parts.length > 10) return;
    const suffix = getStaticString(parts[parts.length - 1]);
    if (!suffix || !/\.(?:async\.)?js$/i.test(suffix)) return;

    let prefix = '';
    let hashMap = null;
    let nameMap = null;

    for (let i = 0; i < parts.length - 1; i++) {
      const p = unwrapExpr(parts[i]);
      const lit = getStaticString(p);
      if (lit && lit.endsWith('/') && !hashMap) {
        prefix = lit;
        continue;
      }
      // Look for MemberExpression({ ... }[c]) or LogicalExpression({ ... }[c] || c)
      if (p?.type === 'MemberExpression' && p.computed) {
        const hm = extractHexMap(p.object);
        if (hm) {
          hashMap = hm;
        } else {
          const nm = extractNameMap(p.object);
          if (nm) nameMap = nm;
        }
      } else if (p?.type === 'LogicalExpression' && p.operator === '||') {
        const left = unwrapExpr(p.left);
        if (left?.type === 'MemberExpression' && left.computed) {
          const nm = extractNameMap(left.object);
          if (nm) nameMap = nm;
        }
      }
    }

    if (!hashMap) return;
    const hasDotBeforeHash = parts.some((p) => getStaticString(p) === '.');
    const sep = hasDotBeforeHash ? '.' : '';
    for (const [chunkId, hash] of hashMap.entries()) {
      const resolvedName = nameMap?.get(chunkId) || chunkId;
      const urlPath = `${prefix}${resolvedName}${sep}${hash}${suffix}`;
      if (urlPath.length < 200) discovered.add(urlPath);
    }
  });

  return [...discovered];
}

function getPropertyKeyName(prop) {
  if (!prop) return null;
  if (prop.type === 'Identifier') return prop.name;
  if (prop.type === 'Literal' && (typeof prop.value === 'string' || typeof prop.value === 'number')) {
    return String(prop.value);
  }
  return null;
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

/**
 * Analyze a single JS/TS/JSX/TSX/Vue source or minified bundle string using oxc-parser.
 * Returns discovered API capability candidates, lazy chunk imports, routes, and baseURL hints.
 */
export function extractFromCode(code, filename = 'bundle.js', options = {}) {
  const evidenceTag = options.evidenceTag || 'bundle';

  if (filename.endsWith('.vue')) {
    const scripts = extractVueScripts(code);
    const merged = { capabilities: [], chunkImports: [], routes: [], baseUrls: [] };
    for (let i = 0; i < scripts.length; i++) {
      const sub = extractFromCode(scripts[i].code, `${filename}.script${i}${scripts[i].ext}`, options);
      merged.capabilities.push(...sub.capabilities);
      merged.chunkImports.push(...sub.chunkImports);
      merged.routes.push(...sub.routes);
      merged.baseUrls.push(...sub.baseUrls);
    }
    return merged;
  }

  let parsed;
  try {
    parsed = parseSync(filename, code, { sourceType: 'unambiguous' });
  } catch {
    return { capabilities: [], chunkImports: [], routes: [], baseUrls: [] };
  }

  const program = parsed.program;
  if (!program) return { capabilities: [], chunkImports: [], routes: [], baseUrls: [] };

  // Pass 1: Build lightweight intra-file constant / enum / TS interface tables
  const stringConsts = new Map();
  const objectConsts = new Map(); // name -> Map<prop, string>
  const tsInterfaces = new Map(); // InterfaceName -> { fieldName: { type, required, description, enum } }
  const baseUrls = new Set();
  const chunkImports = new Set();
  const routes = new Set();
  const gqlStrings = new Map(); // varName -> parsed GraphQL info
  const capabilities = [];

  function evalStringExpr(rawNode, depth = 0, paramCounter = { n: 0 }, fnParams = new Set()) {
    const node = unwrapExpr(rawNode);
    if (!node || depth > 8) return null;
    if (node.type === 'Literal' && typeof node.value === 'string') {
      return node.value;
    }
    if (node.type === 'Identifier') {
      if (!fnParams.has(node.name) && stringConsts.has(node.name)) return stringConsts.get(node.name);
      // Treat function parameter or unknown identifier inside URL interpolation as path param
      const name = node.name !== 'id' && /^[a-z]{1,2}$/.test(node.name) ? `param${paramCounter.n++}` : node.name;
      return `:${name}`;
    }
    if (node.type === 'MemberExpression' && !node.computed) {
      const objName = node.object?.type === 'Identifier' ? node.object.name : null;
      const propName = getPropertyKeyName(node.property);
      if (objName && propName && !fnParams.has(objName) && objectConsts.has(objName)) {
        const val = objectConsts.get(objName).get(propName);
        if (typeof val === 'string') return val;
      }
      if (propName && propName.length > 1) return `:${propName}`;
      return `:param${paramCounter.n++}`;
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = evalStringExpr(node.left, depth + 1, paramCounter, fnParams);
      const right = evalStringExpr(node.right, depth + 1, paramCounter, fnParams);
      if (left !== null && right !== null) return `${left}${right}`;
      return null;
    }
    if (node.type === 'TemplateLiteral') {
      let acc = '';
      for (let i = 0; i < node.quasis.length; i++) {
        acc += node.quasis[i].value?.cooked ?? node.quasis[i].value?.raw ?? '';
        if (i < node.expressions.length) {
          const expr = unwrapExpr(node.expressions[i]);
          if (expr?.type === 'Identifier' && !fnParams.has(expr.name) && stringConsts.has(expr.name)) {
            acc += stringConsts.get(expr.name);
          } else if (expr?.type === 'MemberExpression' && !expr.computed) {
            const objName = expr.object?.type === 'Identifier' ? expr.object.name : null;
            const propName = getPropertyKeyName(expr.property);
            const resolved = objName && propName && !fnParams.has(objName) ? objectConsts.get(objName)?.get(propName) : null;
            if (resolved) acc += resolved;
            else acc += `:${propName || `param${paramCounter.n++}`}`;
          } else if (expr?.type === 'Identifier') {
            const pName = expr.name !== 'id' && /^[a-z]{1,2}$/.test(expr.name) ? `param${paramCounter.n++}` : expr.name;
            acc += `:${pName}`;
          } else {
            acc += `:param${paramCounter.n++}`;
          }
        }
      }
      return acc;
    }
    return null;
  }

  function looksLikeApiUrl(str) {
    if (!str || typeof str !== 'string') return false;
    const s = str.trim();
    if (s.length < 2 || s.length > 260) return false;
    if (IGNORED_EXTERNAL_HOSTS.test(s)) return false;
    if (/^https?:\/\//i.test(s)) {
      return /\/(api|graphql|gql|trpc|rpc|rest|v\d+|auth|admin|system|orders?|users?|customers?|inventory)\b/i.test(s);
    }
    if (!s.startsWith('/')) return false;
    if (/\.(css|js|mjs|png|jpe?g|svg|gif|webp|woff2?|ttf|ico|html?|map)$/i.test(s)) return false;
    // Must contain at least one alphabetic segment
    return /^\/[a-zA-Z0-9_.:/-]+(\?.*)?$/.test(s) && /[a-zA-Z]/.test(s);
  }

  function extractObjectFields(objNode) {
    const fields = {};
    if (!objNode || objNode.type !== 'ObjectExpression') return fields;
    for (const prop of objNode.properties || []) {
      if (prop.type !== 'Property') continue;
      const key = getPropertyKeyName(prop.key);
      if (!key) continue;
      let type = 'string';
      let example;
      if (prop.value?.type === 'Literal') {
        type = typeof prop.value.value;
        example = prop.value.value;
      } else if (prop.value?.type === 'ArrayExpression') {
        type = 'array';
      } else if (prop.value?.type === 'ObjectExpression') {
        type = 'object';
      }
      fields[key] = { type, required: false, example };
    }
    return fields;
  }

  // Pass 0: Extract Webpack 4/5 runtime chunk hash maps
  for (const wpChunk of extractWebpackChunkMaps(program)) {
    chunkImports.add(wpChunk);
  }

  // Pass 1 walk: constants, enums, TS interfaces, lazy chunks, baseURLs
  walkAst(program, (node) => {
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const name = node.id.name;
      const isShortMinified = name.length <= 2;
      const shouldStoreStr = (val) =>
        !isShortMinified || val.startsWith('/') || /^https?:\/\//i.test(val) || /^(GET|POST|PUT|PATCH|DELETE)$/i.test(val);
      if (node.init.type === 'Literal' && typeof node.init.value === 'string') {
        const val = node.init.value;
        if (shouldStoreStr(val)) stringConsts.set(name, val);
        const gql = parseGraphqlString(val);
        if (gql) gqlStrings.set(name, gql);
      } else if (node.init.type === 'TemplateLiteral' && node.init.expressions.length === 0) {
        const val = node.init.quasis[0]?.value?.cooked ?? '';
        if (shouldStoreStr(val)) stringConsts.set(name, val);
        const gql = parseGraphqlString(val);
        if (gql) gqlStrings.set(name, gql);
      } else if (node.init.type === 'ObjectExpression') {
        const map = new Map();
        for (const prop of node.init.properties || []) {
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
          sourceFile: filename
        });
      }
    }

    // Compiled TypeScript enum assignment: e.List = "/api/list"
    if (
      node.type === 'AssignmentExpression' &&
      node.left?.type === 'MemberExpression' &&
      node.left.object?.type === 'Identifier' &&
      node.right?.type === 'Literal' &&
      typeof node.right.value === 'string'
    ) {
      const objName = node.left.object.name;
      const propName = getPropertyKeyName(node.left.property);
      if (propName) {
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

    // Static ES import: import ... from "../js/bootstrap-xxx.js"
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

    // Vite __vite__mapDeps / preload arrays: ["js/bootstrap-xxx.js", "assets/foo-123.js", ...]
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

    // Webpack 5 / Umi / Rspack async chunk manifest literals: "src_pages_Admin_tsx_xxx.yyy.async.js"
    if (node.type === 'Literal' && typeof node.value === 'string') {
      const s = node.value;
      if (
        s.length > 8 &&
        s.length < 180 &&
        /^(?:\.?\/)?(?:[a-zA-Z0-9_/-]+\.)?[0-9a-f]{6,12}\.async\.js$/i.test(s)
      ) {
        chunkImports.add(s);
      }
    }

    // baseURL detection: { baseURL: "/api/v1" } or { baseURL: `/api/v1` }
    if (node.type === 'Property') {
      const k = getPropertyKeyName(node.key);
      const sval = getStaticString(node.value);
      if ((k === 'baseURL' || k === 'baseUrl') && sval && (sval.startsWith('/') || /^https?:\/\//i.test(sval))) {
        baseUrls.add(sval);
      }
      if (k === 'path' && sval && sval.startsWith('/') && sval.length <= 80 && !sval.includes(' ')) {
        routes.add(sval);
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
        out[name] = { kind: 'object', fields: tsInterfaces.get(simple.refName) };
      } else if (simple.type === 'object' && simple.fields) {
        out[name] = { kind: 'object', fields: simple.fields };
      } else {
        out[name] = { kind: 'scalar', meta: { type: simple.type, enum: simple.enum, required: !p.optional } };
      }
    }
    return out;
  }

  function extractFromPayloadNode(payloadNode, fnSchemas) {
    if (!payloadNode) return { fields: {}, graphql: null };

    // Unwrap JSON.stringify(arg)
    if (
      payloadNode.type === 'CallExpression' &&
      payloadNode.callee?.type === 'MemberExpression' &&
      payloadNode.callee.object?.name === 'JSON' &&
      payloadNode.callee.property?.name === 'stringify' &&
      payloadNode.arguments?.[0]
    ) {
      return extractFromPayloadNode(payloadNode.arguments[0], fnSchemas);
    }

    // Identifier referring to typed function param in --repo mode
    if (payloadNode.type === 'Identifier' && fnSchemas[payloadNode.name]?.kind === 'object') {
      return { fields: fnSchemas[payloadNode.name].fields, graphql: null };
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
          ...(variablesNode?.type === 'ObjectExpression' ? extractObjectFields(variablesNode) : {})
        };
        // Enrich variable types from --repo fn annotations
        if (variablesNode?.type === 'ObjectExpression') {
          for (const prop of variablesNode.properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k && prop.value?.type === 'Identifier' && fnSchemas[prop.value.name]?.kind === 'scalar') {
              varFields[k] = { ...varFields[k], ...fnSchemas[prop.value.name].meta };
            }
          }
        }
        return {
          fields: varFields,
          graphql: {
            operationName: opName || gqlParsed?.operationName || '',
            graphqlType: gqlParsed?.graphqlType || (/^(update|create|delete|set|mutate)/i.test(opName) ? 'mutation' : 'query'),
            graphqlQuery: gqlParsed?.query || ''
          }
        };
      }
      // Normal REST object payload
      const fields = extractObjectFields(payloadNode);
      for (const prop of payloadNode.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (k && prop.value?.type === 'Identifier' && fnSchemas[prop.value.name]?.kind === 'scalar') {
          fields[k] = { ...fields[k], ...fnSchemas[prop.value.name].meta };
        }
      }
      return { fields, graphql: null };
    }

    return { fields: {}, graphql: null };
  }

  // Pass 2: Extract API capability candidates from CallExpressions
  const defaultBaseUrl = baseUrls.size === 1 ? [...baseUrls][0] : '';

  walkAst(program, (node, ctx) => {
    if (node.type !== 'CallExpression') return;
    const args = node.arguments || [];
    if (args.length === 0) return;

    const fnSchemas = inferRepoFnParamSchemas(ctx.fnNode);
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

    // Helper to extract from an options/config object ({ url, method, params, data/body })
    function tryConfigObject(objNode, forcedMethod = null) {
      if (!objNode || objNode.type !== 'ObjectExpression') return false;
      let urlNode = null;
      let methodNode = null;
      let paramsNode = null;
      let dataNode = null;
      let baseUrlNode = null;

      for (const prop of objNode.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (k === 'url' || k === 'endpoint') urlNode = prop.value;
        else if (k === 'method') methodNode = prop.value;
        else if (k === 'params' || k === 'query') paramsNode = prop.value;
        else if (k === 'data' || k === 'body' || k === 'payload') dataNode = prop.value;
        else if (k === 'baseURL' || k === 'baseUrl') baseUrlNode = prop.value;
      }

      if (!urlNode) return false;
      const resolvedUrl = evalStringExpr(urlNode, 0, { n: 0 }, fnParams);
      if (!looksLikeApiUrl(resolvedUrl)) return false;

      let methodStr = forcedMethod;
      if (!methodStr && methodNode) {
        const mVal = evalStringExpr(methodNode, 0, { n: 0 }, fnParams);
        methodStr = normalizeMethod(mVal);
        if (!methodStr) return false; // Explicitly reject invalid methods like method: "render"
      }
      if (!methodStr) methodStr = 'GET';

      const localBase = baseUrlNode ? evalStringExpr(baseUrlNode, 0, { n: 0 }, fnParams) || '' : defaultBaseUrl;
      const effectiveBase = localBase && resolvedUrl.startsWith(localBase) ? '' : localBase;

      const queryInfo = extractFromPayloadNode(paramsNode, fnSchemas);
      const bodyInfo = extractFromPayloadNode(dataNode, fnSchemas);

      capabilities.push({
        method: methodStr,
        url: resolvedUrl,
        baseUrl: effectiveBase,
        symbolName: ctx.fnName || '',
        description: jsDoc,
        operationName: bodyInfo.graphql?.operationName || '',
        graphqlType: bodyInfo.graphql?.graphqlType || '',
        graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
        queryParams: queryInfo.fields,
        bodyParams: bodyInfo.fields,
        evidence: [evidenceTag],
        sourceFile: filename
      });
      return true;
    }

    // Unwrap ParenthesizedExpression + Webpack/Babel/SWC ESM interop indirect calls: (0, eF.request)(url, opts)
    const callee = unwrapCallee(node.callee);

    // Pattern 1: fetch(url, init?)
    if (
      (callee?.type === 'Identifier' && callee.name === 'fetch') ||
      (callee?.type === 'MemberExpression' &&
        callee.object?.name === 'window' &&
        getPropertyKeyName(callee.property) === 'fetch')
    ) {
      const resolvedUrl = evalStringExpr(args[0], 0, { n: 0 }, fnParams);
      if (looksLikeApiUrl(resolvedUrl)) {
        let methodStr = 'GET';
        let bodyNode = null;
        if (args[1]?.type === 'ObjectExpression') {
          for (const prop of args[1].properties || []) {
            if (prop.type !== 'Property') continue;
            const k = getPropertyKeyName(prop.key);
            if (k === 'method') methodStr = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams)) || 'GET';
            else if (k === 'body') bodyNode = prop.value;
          }
        }
        const bodyInfo = extractFromPayloadNode(bodyNode, fnSchemas);
        capabilities.push({
          method: methodStr,
          url: resolvedUrl,
          baseUrl: defaultBaseUrl && !resolvedUrl.startsWith(defaultBaseUrl) ? defaultBaseUrl : '',
          symbolName: ctx.fnName || '',
          description: jsDoc,
          operationName: bodyInfo.graphql?.operationName || '',
          graphqlType: bodyInfo.graphql?.graphqlType || '',
          graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
          queryParams: {},
          bodyParams: bodyInfo.fields,
          evidence: [evidenceTag],
          sourceFile: filename
        });
        return;
      }
    }

    // Pattern 2: member HTTP methods — axios.get(url, cfg), this.http.post(url, body), defHttp.get({ url, params }), (0, eF.request)(url, opts)
    if (callee?.type === 'MemberExpression' && !callee.computed) {
      const propName = getPropertyKeyName(callee.property)?.toLowerCase();
      if (propName && HTTP_METHOD_PROPS.has(propName)) {
        const forcedMethod = propName === 'request' ? null : propName.toUpperCase();
        // Vben / Axios config object style: defHttp.get({ url: Api.List, params })
        if (args[0]?.type === 'ObjectExpression') {
          if (tryConfigObject(args[0], forcedMethod)) return;
        }
        // Standard style: axios.post(url, data, config), axios.get(url, config), or Umi request(url, { method, params, data })
        const resolvedUrl = evalStringExpr(args[0], 0, { n: 0 }, fnParams);
        if (looksLikeApiUrl(resolvedUrl)) {
          let methodStr = forcedMethod || 'GET';
          let queryFields = {};
          let bodyInfo = { fields: {}, graphql: null };

          if (propName === 'request' && args[1]?.type === 'ObjectExpression') {
            for (const prop of args[1].properties || []) {
              if (prop.type !== 'Property') continue;
              const k = getPropertyKeyName(prop.key);
              if (k === 'method') {
                const parsedM = normalizeMethod(evalStringExpr(prop.value, 0, { n: 0 }, fnParams));
                if (parsedM) methodStr = parsedM;
              } else if (k === 'params' || k === 'query') {
                queryFields = extractFromPayloadNode(prop.value, fnSchemas).fields;
              } else if (k === 'data' || k === 'body' || k === 'payload') {
                bodyInfo = extractFromPayloadNode(prop.value, fnSchemas);
              }
            }
          } else {
            const isBodyMethod = methodStr === 'POST' || methodStr === 'PUT' || methodStr === 'PATCH';
            bodyInfo = isBodyMethod ? extractFromPayloadNode(args[1], fnSchemas) : { fields: {}, graphql: null };
            const cfgNode = isBodyMethod ? args[2] : args[1];
            if (cfgNode?.type === 'ObjectExpression') {
              for (const prop of cfgNode.properties || []) {
                if (prop.type === 'Property' && getPropertyKeyName(prop.key) === 'params') {
                  queryFields = extractFromPayloadNode(prop.value, fnSchemas).fields;
                }
              }
            }
          }

          capabilities.push({
            method: methodStr,
            url: resolvedUrl,
            baseUrl: defaultBaseUrl && !resolvedUrl.startsWith(defaultBaseUrl) ? defaultBaseUrl : '',
            symbolName: ctx.fnName || '',
            description: jsDoc,
            operationName: bodyInfo.graphql?.operationName || '',
            graphqlType: bodyInfo.graphql?.graphqlType || '',
            graphqlQuery: bodyInfo.graphql?.graphqlQuery || '',
            queryParams: queryFields,
            bodyParams: bodyInfo.fields,
            evidence: [evidenceTag],
            sourceFile: filename
          });
          return;
        }
      }
    }

    // Pattern 2.5: tRPC client procedures — trpc.orders.list.useQuery(input) / api.orders.approve.mutate(input)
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
          const inputFields = extractFromPayloadNode(args[0], fnSchemas).fields;
          capabilities.push({
            method: isMutation ? 'POST' : 'GET',
            url: `/api/trpc/${procPath}`,
            symbolName: chain[chain.length - 1],
            description: jsDoc,
            queryParams: isMutation ? {} : inputFields,
            bodyParams: isMutation ? inputFields : {},
            evidence: [evidenceTag],
            sourceFile: filename
          });
          return;
        }
      }
    }

    // Pattern 3: Generic wrapped request helper — request({ url, method, params, data }) or minified n({ url, ... })
    if (args[0]?.type === 'ObjectExpression') {
      tryConfigObject(args[0], null);
    }
  });

  return {
    capabilities,
    chunkImports: [...chunkImports],
    routes: [...routes],
    baseUrls: [...baseUrls]
  };
}
