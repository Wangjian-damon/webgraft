/**
 * Lexical, Webpack, and Cross-Chunk Call-Site & Form/Rules Schema Extractor.
 *
 * Recovers body/query/path parameter schemas for minified API wrapper functions
 * (e.g., `@hey-api/openapi-ts`, `oazapfts`, RuoYi Webpack Vue 2, GVA Vite Vue 3,
 * Vben, React `useState`) strictly from verified AST call sites without guessing:
 *  - Direct object literals & nested `{ body, query, path, *Dto }` wrappers
 *  - Vue 2 Options API `this.form` / `this.queryParams` + sibling `rules: { k: [{ required: !0 }] }`
 *    (strictly excluding search/query/filter objects from edit-form required flags)
 *  - Vue 3 Composition API `ref({...}).value` / `reactive({...})` + sibling `rules`
 *  - React `const [form] = useState({...})`
 *  - Webpack 4/5 intra-chunk module exports (`n.d(t, "e", () => fn)` + string & numeric module IDs)
 *  - Strict lexical shadowing across params, catch clauses, and all destructured local declarations
 */

import {
  unwrapExpr,
  unwrapCallee,
  getStaticString,
  getPropertyKeyName,
  walkAst,
  VISITOR_KEYS,
  getChildKeys
} from './ast-utils.mjs';

const NESTED_PAYLOAD_KEYS = new Set(['body', 'data', 'payload', 'params', 'query', 'path']);
const DTO_PROP_KEY_RE = /(?:Dto|DTO|Input|Payload|Params|Request|Body|Form|Filter|Query|Options)$/;
const FORM_REF_WRAPPER_RE = /^(?:ref|shallowRef|reactive|shallowReactive|useState|useReactive|structuredClone)$/i;
const QUERY_OR_FILTER_FORM_RE = /(?:query|search|filter|list|pager|pagination)/i;
const UNSAFE_OBJ_KEYS = new Set(['__proto__', 'prototype', 'constructor']);
const MAX_FORM_OBJECT_FIELDS = 40;

function getSafeStaticPropKey(prop) {
  if (!prop || prop.type !== 'Property') return null;
  if (prop.computed && prop.key?.type !== 'Literal') return null;
  const k = getPropertyKeyName(prop.key);
  if (!k || k.length > 64 || UNSAFE_OBJ_KEYS.has(k)) return null;
  return k;
}

function getStaticModuleId(rawNode) {
  const n = unwrapExpr(rawNode);
  if (!n) return null;
  if (n.type === 'Literal') {
    if (typeof n.value === 'string' && n.value.length > 0) return n.value;
    if (typeof n.value === 'number' && Number.isFinite(n.value)) return String(n.value);
  }
  return getStaticString(n);
}

function collectPatternNames(pat, out = new Set()) {
  if (!pat || typeof pat !== 'object') return out;
  if (pat.type === 'Identifier' && pat.name) {
    out.add(pat.name);
  } else if (pat.type === 'AssignmentPattern') {
    collectPatternNames(pat.left, out);
  } else if (pat.type === 'RestElement') {
    collectPatternNames(pat.argument, out);
  } else if (pat.type === 'ArrayPattern') {
    for (const el of pat.elements || []) collectPatternNames(el, out);
  } else if (pat.type === 'ObjectPattern') {
    for (const prop of pat.properties || []) {
      if (prop.type === 'RestElement') collectPatternNames(prop.argument, out);
      else if (prop.type === 'Property') collectPatternNames(prop.value, out);
    }
  }
  return out;
}

/**
 * Evaluate boolean literal including Terser minified `!0` (true) / `!1` (false).
 */
export function extractStaticBool(rawNode) {
  const n = unwrapExpr(rawNode);
  if (!n) return null;
  if (n.type === 'Literal' && typeof n.value === 'boolean') return n.value;
  if (n.type === 'UnaryExpression' && n.operator === '!') {
    const arg = unwrapExpr(n.argument);
    if (arg?.type === 'Literal') return !arg.value;
  }
  return null;
}

/**
 * Extract field names marked `required: true` (or `required: !0`) inside an ElementUI / AntD / Vben `rules` object.
 * @param {any} rulesObjNode
 * @returns {Set<string>}
 */
export function extractValidationRequiredKeys(rulesObjNode) {
  const required = new Set();
  const obj = unwrapExpr(rulesObjNode);
  if (!obj || obj.type !== 'ObjectExpression') return required;
  for (const prop of obj.properties || []) {
    const fieldName = getSafeStaticPropKey(prop);
    if (!fieldName) continue;
    const val = unwrapExpr(prop.value);
    const items = val?.type === 'ArrayExpression' ? val.elements || [] : val?.type === 'ObjectExpression' ? [val] : [];
    for (const item of items) {
      const ruleObj = unwrapExpr(item);
      if (ruleObj?.type !== 'ObjectExpression') continue;
      for (const rp of ruleObj.properties || []) {
        if (getSafeStaticPropKey(rp) === 'required' && extractStaticBool(rp.value) === true) {
          required.add(fieldName);
          break;
        }
      }
    }
  }
  return required;
}

function mergeFields(target = {}, incoming = {}) {
  const out = {};
  for (const [k, v] of Object.entries(target || {})) {
    if (!k || k.length > 64 || UNSAFE_OBJ_KEYS.has(k)) continue;
    out[k] = { ...v };
  }
  for (const [k, v] of Object.entries(incoming || {})) {
    if (!k || k.length > 64 || UNSAFE_OBJ_KEYS.has(k)) continue;
    const prev = Object.hasOwn(out, k) ? out[k] : null;
    if (!prev) {
      out[k] = { ...v };
    } else {
      out[k] = {
        ...prev,
        ...v,
        type: v.type && v.type !== 'string' ? v.type : prev.type || v.type || 'string',
        required: Boolean(prev.required || v.required),
        example: prev.example !== undefined ? prev.example : v.example
      };
    }
  }
  return out;
}

export function mergeCallArgShape(target, incoming) {
  if (!incoming) return target || { fields: {}, nested: {} };
  const base = target || { fields: {}, nested: {} };
  const nested = {};
  for (const [nk, nf] of Object.entries(base.nested || {})) {
    if (!UNSAFE_OBJ_KEYS.has(nk)) nested[nk] = mergeFields({}, nf);
  }
  for (const [nk, nf] of Object.entries(incoming.nested || {})) {
    if (UNSAFE_OBJ_KEYS.has(nk)) continue;
    const prev = Object.hasOwn(nested, nk) ? nested[nk] : {};
    nested[nk] = mergeFields(prev, nf);
  }
  return {
    fields: mergeFields(base.fields || {}, incoming.fields || {}),
    nested
  };
}

/**
 * Extract static field map from a form/payload ObjectExpression, skipping computed keys,
 * unsafe prototype keys, method/function entries, and overly large state bags.
 * @param {any} objNode
 * @param {Set<string> | null} [requiredKeys]
 * @param {((name: string) => Record<string, any> | null) | Map<string, Record<string, any>> | null} [resolveForm]
 * @param {number} [depth]
 */
export function extractFormObjectFields(objNode, requiredKeys = null, resolveForm = null, depth = 0) {
  const obj = unwrapExpr(objNode);
  if (!obj || obj.type !== 'ObjectExpression' || depth > 2) return null;
  const props = obj.properties || [];
  if (props.length === 0 || props.length > MAX_FORM_OBJECT_FIELDS) return null;

  const lookupForm =
    typeof resolveForm === 'function'
      ? resolveForm
      : resolveForm && typeof resolveForm.get === 'function'
        ? (name) => resolveForm.get(name) || null
        : null;

  let fields = {};
  let methodCount = 0;
  for (const prop of props) {
    if (prop.type === 'SpreadElement') {
      const arg = unwrapExpr(prop.argument);
      if (arg?.type === 'Identifier' && lookupForm) {
        const spreadFields = lookupForm(arg.name);
        if (spreadFields) fields = mergeFields(fields, spreadFields);
      } else if (arg?.type === 'ObjectExpression') {
        const sub = extractFormObjectFields(arg, requiredKeys, resolveForm, depth + 1);
        if (sub) fields = mergeFields(fields, sub);
      }
      continue;
    }
    const key = getSafeStaticPropKey(prop);
    if (!key) continue;
    const val = unwrapExpr(prop.value);
    if (prop.method || val?.type === 'FunctionExpression' || val?.type === 'ArrowFunctionExpression') {
      methodCount += 1;
      continue;
    }
    let type = 'string';
    let example;
    if (val?.type === 'Literal') {
      if (val.value === null) {
        type = 'string';
      } else {
        type = typeof val.value;
        example = val.value;
      }
    } else if (val?.type === 'UnaryExpression' && val.operator === '!') {
      const b = extractStaticBool(val);
      if (b !== null) {
        type = 'boolean';
        example = b;
      }
    } else if (val?.type === 'UnaryExpression' && val.operator === 'void') {
      type = 'string';
    } else if (val?.type === 'ArrayExpression') {
      type = 'array';
    } else if (val?.type === 'ObjectExpression') {
      type = 'object';
    } else if (val?.type === 'NewExpression' && val.callee?.type === 'Identifier' && val.callee.name === 'File') {
      type = 'file';
    }
    fields[key] = {
      type,
      required: Boolean(requiredKeys?.has(key)),
      ...(example !== undefined ? { example } : {})
    };
  }
  const fieldCount = Object.keys(fields).length;
  if (fieldCount === 0 || (methodCount > 0 && methodCount >= fieldCount)) return null;
  return fields;
}

function applyRequiredKeys(fields, requiredKeys) {
  if (!fields || !requiredKeys || requiredKeys.size === 0) return fields;
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    if (UNSAFE_OBJ_KEYS.has(k)) continue;
    out[k] = requiredKeys.has(k) ? { ...v, required: true } : { ...v };
  }
  return out;
}

/**
 * Unwrap Vue 3 `ref({...})` / `reactive({...})` / React `useState({...})` / `Object.assign({}, {...})`
 * or a plain `ObjectExpression` initializer into its underlying object fields.
 */
function extractInitializerFormFields(initNode, scopeForms) {
  const init = unwrapExpr(initNode);
  if (!init) return null;
  if (init.type === 'ObjectExpression') {
    return extractFormObjectFields(init, null, scopeForms);
  }
  if (init.type === 'CallExpression' && (init.arguments?.length || 0) >= 1) {
    const callee = unwrapCallee(init.callee);
    const calleeName =
      callee?.type === 'Identifier'
        ? callee.name
        : callee?.type === 'MemberExpression' && !callee.computed
          ? getPropertyKeyName(callee.property) || ''
          : '';
    if (calleeName && (FORM_REF_WRAPPER_RE.test(calleeName) || calleeName.length <= 2)) {
      const arg0 = unwrapExpr(init.arguments[0]);
      if (arg0?.type === 'ObjectExpression') {
        return extractFormObjectFields(arg0, null, scopeForms);
      }
    }
    if (
      callee?.type === 'MemberExpression' &&
      callee.object?.type === 'Identifier' &&
      callee.object.name === 'Object' &&
      getPropertyKeyName(callee.property) === 'assign'
    ) {
      let merged = {};
      for (const a of init.arguments) {
        const ua = unwrapExpr(a);
        if (ua?.type === 'ObjectExpression') {
          const f = extractFormObjectFields(ua, null, scopeForms);
          if (f) merged = mergeFields(merged, f);
        } else if (ua?.type === 'Identifier' && scopeForms?.has(ua.name)) {
          merged = mergeFields(merged, scopeForms.get(ua.name));
        }
      }
      return Object.keys(merged).length > 0 ? merged : null;
    }
  }
  return null;
}

/**
 * Extract Vue 2 Options API `data() { return { form: {...}, queryParams: {...}, rules: {...} }; }`
 * from a component ObjectExpression.
 */
function extractVue2ComponentData(compObjNode) {
  if (!compObjNode || compObjNode.type !== 'ObjectExpression') return null;
  let dataFn = null;
  let rulesNode = null;
  for (const prop of compObjNode.properties || []) {
    const k = getSafeStaticPropKey(prop);
    if (!k) continue;
    if (k === 'data') {
      const v = unwrapExpr(prop.value);
      if (v?.type === 'FunctionExpression' || v?.type === 'ArrowFunctionExpression') dataFn = v;
    } else if (k === 'rules') {
      rulesNode = prop.value;
    }
  }
  if (!dataFn) return null;

  let retObj = null;
  if (dataFn.body?.type === 'ObjectExpression') {
    retObj = dataFn.body;
  } else if (dataFn.body?.type === 'BlockStatement') {
    for (const stmt of dataFn.body.body || []) {
      if (stmt.type === 'ReturnStatement') {
        const arg = unwrapExpr(stmt.argument);
        if (arg?.type === 'ObjectExpression') {
          retObj = arg;
          break;
        }
      }
    }
  }
  if (!retObj) return null;

  const requiredKeys = rulesNode ? extractValidationRequiredKeys(rulesNode) : new Set();
  const propObjects = new Map();
  for (const prop of retObj.properties || []) {
    const k = getSafeStaticPropKey(prop);
    if (!k) continue;
    if (k === 'rules' && prop.value?.type === 'ObjectExpression') {
      for (const rk of extractValidationRequiredKeys(prop.value)) requiredKeys.add(rk);
      continue;
    }
    const v = unwrapExpr(prop.value);
    if (v?.type === 'ObjectExpression') {
      const f = extractFormObjectFields(v);
      if (f) propObjects.set(k, f);
    }
  }
  if (propObjects.size === 0) return null;

  if (requiredKeys.size > 0) {
    for (const [k, f] of propObjects.entries()) {
      // Never apply edit-form validation `rules` required flags onto search/filter/query objects
      // (otherwise optional GET list filters fail Pre-Flight validation with MISSING_REQUIRED).
      if (QUERY_OR_FILTER_FORM_RE.test(k)) continue;
      propObjects.set(k, applyRequiredKeys(f, requiredKeys));
    }
  }
  return propObjects;
}

/**
 * Resolve a single call-site argument AST node into `{ fields, nested }`.
 */
function resolveCallArgShape(rawArg, lookupScopeForm, lookupThisForm) {
  const arg = unwrapExpr(rawArg);
  if (!arg) return null;

  if (arg.type === 'ObjectExpression') {
    const fields = extractFormObjectFields(arg, null, lookupScopeForm) || {};
    const nested = {};
    for (const prop of arg.properties || []) {
      const k = getSafeStaticPropKey(prop);
      if (!k) continue;
      if (!NESTED_PAYLOAD_KEYS.has(k) && !DTO_PROP_KEY_RE.test(k)) continue;
      const val = unwrapExpr(prop.value);
      let subFields = null;
      if (val?.type === 'ObjectExpression') {
        subFields = extractFormObjectFields(val, null, lookupScopeForm);
      } else if (val?.type === 'Identifier') {
        subFields = lookupScopeForm(val.name);
      } else if (
        val?.type === 'MemberExpression' &&
        !val.computed &&
        val.object?.type === 'Identifier' &&
        getPropertyKeyName(val.property) === 'value'
      ) {
        subFields = lookupScopeForm(val.object.name);
      } else if (val?.type === 'MemberExpression' && !val.computed && val.object?.type === 'ThisExpression') {
        const pk = getPropertyKeyName(val.property);
        if (pk) subFields = lookupThisForm(pk);
      }
      if (subFields && Object.keys(subFields).length > 0) {
        nested[k] = subFields;
      }
    }
    if (Object.keys(fields).length === 0 && Object.keys(nested).length === 0) return null;
    return { fields, nested };
  }

  if (arg.type === 'Identifier') {
    const fields = lookupScopeForm(arg.name);
    if (fields && Object.keys(fields).length > 0) return { fields, nested: {} };
    return null;
  }

  if (arg.type === 'MemberExpression' && !arg.computed) {
    if (arg.object?.type === 'ThisExpression') {
      const pk = getPropertyKeyName(arg.property);
      const fields = pk ? lookupThisForm(pk) : null;
      if (fields && Object.keys(fields).length > 0) return { fields, nested: {} };
    } else if (arg.object?.type === 'Identifier' && getPropertyKeyName(arg.property) === 'value') {
      const fields = lookupScopeForm(arg.object.name);
      if (fields && Object.keys(fields).length > 0) return { fields, nested: {} };
    }
  }

  return null;
}

/**
 * Unwrap Webpack 4/5 indirect module export calls:
 * - `Object(i["e"])(...)` -> `{ modVar: 'i', exportKey: 'e' }`
 * - `(0, i.e)(...)` or `i.e(...)` -> `{ modVar: 'i', exportKey: 'e' }`
 */
function parseWebpackExportCallTarget(rawCallee) {
  const callee = unwrapCallee(rawCallee);
  if (!callee) return null;
  if (
    callee.type === 'CallExpression' &&
    callee.callee?.type === 'Identifier' &&
    callee.callee.name === 'Object' &&
    (callee.arguments?.length || 0) === 1
  ) {
    const inner = unwrapExpr(callee.arguments[0]);
    if (inner?.type === 'MemberExpression' && inner.object?.type === 'Identifier') {
      const propKey = inner.computed ? getStaticString(inner.property) : getPropertyKeyName(inner.property);
      if (propKey) return { modVar: inner.object.name, exportKey: propKey };
    }
  }
  if (callee.type === 'MemberExpression' && callee.object?.type === 'Identifier') {
    const propKey = callee.computed ? getStaticString(callee.property) : getPropertyKeyName(callee.property);
    if (propKey) return { modVar: callee.object.name, exportKey: propKey };
  }
  return null;
}

function extractWebpackGetterTargetName(fnNode) {
  const fn = unwrapExpr(fnNode);
  if (!fn || (fn.type !== 'FunctionExpression' && fn.type !== 'ArrowFunctionExpression')) return '';
  if (fn.body?.type === 'Identifier') return fn.body.name;
  if (fn.body?.type === 'BlockStatement' && fn.body.body?.length === 1 && fn.body.body[0].type === 'ReturnStatement') {
    const arg = unwrapExpr(fn.body.body[0].argument);
    if (arg?.type === 'Identifier') return arg.name;
  }
  return '';
}

/**
 * Single-program pass that collects:
 *  - `fnNodeCallSites`: Map<FunctionASTNode, Array<{ fields, nested }>> (strictly lexically + Webpack module-scoped)
 *  - `importedCallSites`: Map<importedLocalName, Array<{ fields, nested }>> (for cross-chunk ESM linking)
 *
 * @param {any} program
 * @param {{ importedFnNames?: Set<string> }} [opts]
 */
export function collectProgramCallSiteSchemas(program, { importedFnNames = null } = {}) {
  /** @type {Map<any, Array<{ fields: Record<string, any>, nested: Record<string, any> }>>} */
  const fnNodeCallSites = new Map();
  /** @type {Map<string, Array<{ fields: Record<string, any>, nested: Record<string, any> }>>} */
  const importedCallSites = new Map();

  if (!program) return { fnNodeCallSites, importedCallSites };

  // Pass A: Index lexical function definitions, ALL declared vars (for shadowing), local form/rules objects,
  // Vue 2 components, and Webpack 4/5 module exports/imports.
  /** @type {Map<any, Map<string, any>>} */
  const scopeFnDefs = new Map(); // scopeKey -> Map<fnName, fnNode>
  /** @type {Map<any, Set<string>>} */
  const scopeDeclaredVars = new Map(); // scopeKey -> Set<varName> (params, catch params, all VariableDeclarator patterns)
  /** @type {Map<any, Map<string, Record<string, any>>>} */
  const scopeFormObjects = new Map(); // scopeKey -> Map<varName, fields>
  /** @type {Map<any, Set<string>>} */
  const scopeRuleRequiredKeys = new Map(); // scopeKey -> Set<fieldName>
  /** @type {Map<any, Map<string, Record<string, any>>>} */
  const vue2ComponentForms = new Map(); // componentObjNode -> Map<propName, fields>
  /** @type {Map<any, { modId: string, requireParam: string, exportsParam: string }>} */
  const webpackModFnMeta = new Map(); // moduleFnNode -> meta
  /** @type {Map<string, { modFn: any, localFnName: string }>} */
  const webpackExportTargets = new Map(); // `${modId}::${exportKey}` -> { modFn, localFnName }
  /** @type {Map<any, Map<string, string>>} */
  const webpackRequireVars = new Map(); // scopeKey -> Map<localVar, requiredModId>

  const recordDeclared = (scopeKey, name) => {
    if (!scopeKey || !name) return;
    if (!scopeDeclaredVars.has(scopeKey)) scopeDeclaredVars.set(scopeKey, new Set());
    scopeDeclaredVars.get(scopeKey).add(name);
  };
  const recordFnDef = (scopeKey, name, fnNode) => {
    if (!scopeKey || !name || !fnNode) return;
    if (!scopeFnDefs.has(scopeKey)) scopeFnDefs.set(scopeKey, new Map());
    scopeFnDefs.get(scopeKey).set(name, fnNode);
    recordDeclared(scopeKey, name);
  };
  const recordFormObj = (scopeKey, name, fields) => {
    if (!scopeKey || !name || !fields || Object.keys(fields).length === 0) return;
    if (!scopeFormObjects.has(scopeKey)) scopeFormObjects.set(scopeKey, new Map());
    scopeFormObjects.get(scopeKey).set(name, fields);
  };

  walkAst(program, (node, ctx) => {
    const scopeKey = ctx.fnStack?.[ctx.fnStack.length - 1] || 'program';
    const defScopeKey =
      node.type === 'FunctionDeclaration'
        ? ctx.fnStack?.[ctx.fnStack.length - 2] || 'program'
        : scopeKey;

    if (
      node.type === 'FunctionDeclaration' ||
      node.type === 'FunctionExpression' ||
      node.type === 'ArrowFunctionExpression'
    ) {
      for (const p of node.params || []) {
        for (const name of collectPatternNames(p)) recordDeclared(node, name);
      }
      if (node.type === 'FunctionDeclaration' && node.id?.name) {
        recordFnDef(defScopeKey, node.id.name, node);
      }
      if (node.type === 'FunctionExpression' && node.id?.name) {
        recordDeclared(node, node.id.name);
      }
    } else if (node.type === 'CatchClause' && node.param) {
      for (const name of collectPatternNames(node.param)) recordDeclared(node, name);
    } else if (node.type === 'VariableDeclarator' && node.id) {
      for (const name of collectPatternNames(node.id)) recordDeclared(scopeKey, name);
      if (node.init) {
        const init = unwrapExpr(node.init);
        if (node.id.type === 'Identifier') {
          const varName = node.id.name;
          if (init?.type === 'FunctionExpression' || init?.type === 'ArrowFunctionExpression') {
            recordFnDef(scopeKey, varName, init);
          } else {
            // Check Webpack require inside module: `var i = n("4b72")` / `var i = n(4832)` / Terser SequenceExpression
            const reqCall =
              init?.type === 'SequenceExpression' && init.expressions?.length > 0
                ? unwrapExpr(init.expressions[init.expressions.length - 1])
                : init;
            if (
              reqCall?.type === 'CallExpression' &&
              reqCall.callee?.type === 'Identifier' &&
              (reqCall.arguments?.length || 0) === 1
            ) {
              const reqCalleeName = reqCall.callee.name;
              for (let s = (ctx.fnStack?.length || 0) - 1; s >= 0; s--) {
                const modFn = ctx.fnStack[s];
                const modMeta = webpackModFnMeta.get(modFn);
                if (modMeta && reqCalleeName === modMeta.requireParam) {
                  const reqId = getStaticModuleId(reqCall.arguments[0]);
                  if (reqId) {
                    if (!webpackRequireVars.has(scopeKey)) webpackRequireVars.set(scopeKey, new Map());
                    webpackRequireVars.get(scopeKey).set(varName, reqId);
                  }
                  break;
                }
                if (scopeDeclaredVars.get(modFn)?.has(reqCalleeName)) {
                  break;
                }
              }
            }
            // Check validation rules object: `const rules = reactive({ ... })` / `const rules = { ... }`
            if (/rules$/i.test(varName)) {
              const rawRules =
                init?.type === 'CallExpression' && init.arguments?.length === 1 ? unwrapExpr(init.arguments[0]) : init;
              const rk = extractValidationRequiredKeys(rawRules);
              if (rk.size > 0) {
                if (!scopeRuleRequiredKeys.has(scopeKey)) scopeRuleRequiredKeys.set(scopeKey, new Set());
                for (const key of rk) scopeRuleRequiredKeys.get(scopeKey).add(key);
              }
            }
            const formFields = extractInitializerFormFields(init, scopeFormObjects.get(scopeKey));
            if (formFields) recordFormObj(scopeKey, varName, formFields);
          }
        } else if (node.id.type === 'ArrayPattern' && node.id.elements?.[0]?.type === 'Identifier') {
          // React `const [form, setForm] = useState({ ... })`
          const formFields = extractInitializerFormFields(init, scopeFormObjects.get(scopeKey));
          if (formFields) recordFormObj(scopeKey, node.id.elements[0].name, formFields);
        }
      }
    } else if (
      node.type === 'Property' &&
      (node.value?.type === 'FunctionExpression' || node.value?.type === 'ArrowFunctionExpression')
    ) {
      // Webpack 4/5 module entry: `"4b72": function(e, t, n) { ... }` or `4832: (e, t, n) => { ... }`
      const modId = getSafeStaticPropKey(node);
      const params = node.value.params || [];
      if (
        modId &&
        /^[0-9a-zA-Z_$/.-]{1,32}$/.test(modId) &&
        params.length >= 2 &&
        params.length <= 3 &&
        params.every((p) => p.type === 'Identifier' && p.name.length <= 2)
      ) {
        webpackModFnMeta.set(node.value, {
          modId,
          exportsParam: params[1].name,
          requireParam: params[2]?.name || ''
        });
      }
    } else if (node.type === 'ObjectExpression') {
      const vue2Forms = extractVue2ComponentData(node);
      if (vue2Forms) vue2ComponentForms.set(node, vue2Forms);
    } else if (node.type === 'CallExpression' && node.callee?.type === 'MemberExpression' && !node.callee.computed) {
      // Webpack `n.d(t, "f", function() { return o; })` or Webpack 5 `n.d(t, { f: () => o })`
      const prop = getPropertyKeyName(node.callee.property);
      const objName = node.callee.object?.type === 'Identifier' ? node.callee.object.name : '';
      if (prop === 'd' && objName && (node.arguments?.length || 0) >= 2) {
        const modFn = ctx.fnStack?.[ctx.fnStack.length - 1];
        const modMeta = modFn ? webpackModFnMeta.get(modFn) : null;
        if (
          modMeta &&
          objName === modMeta.requireParam &&
          node.arguments[0]?.type === 'Identifier' &&
          node.arguments[0].name === modMeta.exportsParam
        ) {
          if (node.arguments.length >= 3) {
            const expKey = getStaticString(node.arguments[1]);
            const targetName = extractWebpackGetterTargetName(node.arguments[2]);
            if (expKey && targetName) {
              webpackExportTargets.set(`${modMeta.modId}::${expKey}`, { modFn, localFnName: targetName });
            }
          } else if (node.arguments[1]?.type === 'ObjectExpression') {
            for (const ep of node.arguments[1].properties || []) {
              const expKey = getSafeStaticPropKey(ep);
              const targetName = extractWebpackGetterTargetName(ep.value);
              if (expKey && targetName) {
                webpackExportTargets.set(`${modMeta.modId}::${expKey}`, { modFn, localFnName: targetName });
              }
            }
          }
        }
      }
    }
  });

  // Apply sibling scope validation `rules` required keys to non-query form objects in the same scope
  for (const [scopeKey, reqKeys] of scopeRuleRequiredKeys.entries()) {
    const forms = scopeFormObjects.get(scopeKey);
    if (!forms) continue;
    for (const [varName, fields] of forms.entries()) {
      if (QUERY_OR_FILTER_FORM_RE.test(varName)) continue;
      forms.set(varName, applyRequiredKeys(fields, reqKeys));
    }
  }

  // Resolve Webpack export targets to exact fnNodes
  /** @type {Map<string, any>} */
  const webpackExportFnNodes = new Map();
  for (const [key, { modFn, localFnName }] of webpackExportTargets.entries()) {
    const fnNode = scopeFnDefs.get(modFn)?.get(localFnName);
    if (fnNode) webpackExportFnNodes.set(key, fnNode);
  }

  const recordTargetArg = (map, targetKey, argIdx, shape) => {
    if (!targetKey || !shape) return;
    if (!map.has(targetKey)) map.set(targetKey, []);
    const arr = map.get(targetKey);
    arr[argIdx] = mergeCallArgShape(arr[argIdx], shape);
  };

  // Pass B: Fast VISITOR_KEYS walk with enclosing Vue 2 component stack & strict lexical shadowing
  const compStack = [];
  const walkCalls = (node, fnStack) => {
    if (!node || typeof node !== 'object') return;
    const type = node.type;
    if (!type) return;

    const pushedComp = type === 'ObjectExpression' && vue2ComponentForms.has(node);
    if (pushedComp) compStack.push(vue2ComponentForms.get(node));

    const isScope =
      type === 'FunctionDeclaration' ||
      type === 'FunctionExpression' ||
      type === 'ArrowFunctionExpression' ||
      type === 'CatchClause';
    if (isScope) fnStack.push(node);

    if (type === 'CallExpression' && (node.arguments?.length || 0) > 0) {
      const args = node.arguments;
      const callee = unwrapCallee(node.callee);

      let targetFnNode = null;
      let targetImportedName = '';

      if (callee?.type === 'Identifier') {
        const name = callee.name;
        let shadowed = false;
        for (let i = fnStack.length - 1; i >= 0; i--) {
          const scope = fnStack[i];
          const hit = scopeFnDefs.get(scope)?.get(name);
          if (hit) {
            targetFnNode = hit;
            break;
          }
          if (scopeDeclaredVars.get(scope)?.has(name)) {
            shadowed = true;
            break;
          }
        }
        if (!targetFnNode && !shadowed) {
          const progHit = scopeFnDefs.get('program')?.get(name) || null;
          if (progHit) {
            targetFnNode = progHit;
          } else if (!scopeDeclaredVars.get('program')?.has(name) && importedFnNames?.has(name)) {
            targetImportedName = name;
          }
        }
      } else if (webpackExportFnNodes.size > 0) {
        const wpTarget = parseWebpackExportCallTarget(node.callee);
        if (wpTarget) {
          for (let i = fnStack.length - 1; i >= 0; i--) {
            const scope = fnStack[i];
            const reqId = webpackRequireVars.get(scope)?.get(wpTarget.modVar);
            if (reqId) {
              targetFnNode = webpackExportFnNodes.get(`${reqId}::${wpTarget.exportKey}`) || null;
              break;
            }
            if (scopeDeclaredVars.get(scope)?.has(wpTarget.modVar)) {
              break;
            }
          }
        }
      }

      if (targetFnNode || targetImportedName) {
        const lookupScopeForm = (varName) => {
          if (!varName) return null;
          for (let i = fnStack.length - 1; i >= 0; i--) {
            const scope = fnStack[i];
            const hit = scopeFormObjects.get(scope)?.get(varName);
            if (hit) return hit;
            if (scopeDeclaredVars.get(scope)?.has(varName)) return null;
          }
          return scopeFormObjects.get('program')?.get(varName) || null;
        };
        const lookupThisForm = (propName) => {
          for (let i = compStack.length - 1; i >= 0; i--) {
            const hit = compStack[i].get(propName);
            if (hit) return hit;
          }
          return null;
        };

        const limit = Math.min(args.length, 3);
        for (let idx = 0; idx < limit; idx++) {
          const shape = resolveCallArgShape(args[idx], lookupScopeForm, lookupThisForm);
          if (!shape) continue;
          if (targetFnNode) recordTargetArg(fnNodeCallSites, targetFnNode, idx, shape);
          if (targetImportedName) recordTargetArg(importedCallSites, targetImportedName, idx, shape);
        }
      }
    }

    const keys = VISITOR_KEYS[type] ?? getChildKeys(node);
    for (let i = 0; i < keys.length; i++) {
      const v = node[keys[i]];
      if (!v || typeof v !== 'object') continue;
      if (Array.isArray(v)) {
        for (let j = 0; j < v.length; j++) {
          const item = v[j];
          if (item && typeof item === 'object' && item.type) walkCalls(item, fnStack);
        }
      } else if (v.type) {
        walkCalls(v, fnStack);
      }
    }

    if (isScope) fnStack.pop();
    if (pushedComp) compStack.pop();
  };

  walkCalls(program, []);
  return { fnNodeCallSites, importedCallSites };
}
