import { unwrapExpr, getStaticString, getPropertyKeyName, walkAst } from './ast-utils.mjs';

/**
 * Extract Webpack 4 / Webpack 5 / Rspack / Rsbuild runtime chunk maps such as:
 * - "static/js/" + ({"chunk-commons":"chunk-commons"}[c] || c) + "." + {"chunk-0b94":"9a9f8c25", ...}[c] + ".js"
 * - `static/js/async/${e}.${({483:"a1b2c3d4"})[e]}.js`
 * - "static/js/async/" + e + "." + (483 === e ? "a1b2c3d4" : "e5f6a7b8") + ".js"
 */
export function extractWebpackChunkMaps(program) {
  const discovered = new Set();
  const scopedObjects = new Map(); // fnNode | 'program' -> Map<name, ObjectExpression>

  walkAst(program, (node, ctx) => {
    const scopeKey = ctx.fnStack?.[ctx.fnStack.length - 1] || 'program';
    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier' && node.init) {
      const init = unwrapExpr(node.init);
      if (init?.type === 'ObjectExpression' && (init.properties?.length || 0) > 0) {
        if (!scopedObjects.has(scopeKey)) scopedObjects.set(scopeKey, new Map());
        scopedObjects.get(scopeKey).set(node.id.name, init);
      }
    } else if (
      node.type === 'AssignmentExpression' &&
      node.left?.type === 'Identifier' &&
      node.right
    ) {
      const right = unwrapExpr(node.right);
      if (right?.type === 'ObjectExpression' && (right.properties?.length || 0) > 0) {
        if (!scopedObjects.has(scopeKey)) scopedObjects.set(scopeKey, new Map());
        scopedObjects.get(scopeKey).set(node.left.name, right);
      }
    }
  });

  function resolveObjectNode(rawNode, ctx = null) {
    const o = unwrapExpr(rawNode);
    if (!o) return null;
    if (o.type === 'ObjectExpression') return o;
    if (o.type === 'Identifier') {
      const stack = ctx?.fnStack || [];
      for (let i = stack.length - 1; i >= 0; i--) {
        const hit = scopedObjects.get(stack[i])?.get(o.name);
        if (hit) return hit;
      }
      return scopedObjects.get('program')?.get(o.name) || null;
    }
    return null;
  }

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

  function isChunkHashValue(v) {
    if (typeof v !== 'string') return false;
    if (/^[0-9a-f]{6,16}$/i.test(v)) return true;
    // Vite 5/6 / Rollup / Turbopack base64url mixed-case hashes (e.g. B9xK2m4p, Qp4rS7tU)
    return /^[A-Za-z0-9_-]{7,16}$/.test(v) && /\d/.test(v) && /[A-Z]/.test(v) && /[a-z]/.test(v);
  }

  function extractHexMap(objNode, allowSingle = false) {
    const o = unwrapExpr(objNode);
    if (!o || o.type !== 'ObjectExpression') return null;
    const map = new Map();
    let hashCount = 0;
    for (const prop of o.properties || []) {
      if (prop.type !== 'Property') continue;
      const k = getPropertyKeyName(prop.key);
      const v = getStaticString(prop.value);
      if (k !== null && v !== null) {
        map.set(k, v);
        if (isChunkHashValue(v)) hashCount += 1;
      }
    }
    if (map.size === 0) return null;
    if (map.size === 1) return allowSingle && hashCount === 1 ? map : null;
    return hashCount / map.size >= 0.7 ? map : null;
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
    while (cur && cur.type === 'ConditionalExpression' && depth < 256) {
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
    // Capture terminal fallback literal (e.g. `e === 101 ? "a1b2c3d4" : "e5f6a7b8"`)
    if (cur && depth > 0) {
      const fallbackVal = getStaticString(cur);
      if (fallbackVal !== null && (!valueTest || valueTest(fallbackVal))) {
        map.set(`alt_${depth}`, fallbackVal);
      }
    }
    return map.size > 0 ? map : null;
  }

  function inspectChunkParts(parts, ctx = null) {
    if (parts.length < 3 || parts.length > 12) return;
    const suffix = getStaticString(parts[parts.length - 1]);
    if (!suffix || !/\.(?:async\.)?js$/i.test(suffix)) return;

    let prefix = '';
    let prefixIdx = -1;
    let directHashPrefix = false;
    for (let i = 0; i < parts.length - 1; i++) {
      const lit = getStaticString(parts[i]);
      if (lit && lit.endsWith('/')) {
        prefix = lit;
        prefixIdx = i;
        break;
      }
    }
    if (!prefix) {
      for (let i = 0; i < parts.length - 1; i++) {
        const lit = getStaticString(parts[i]);
        if (lit && lit.includes('/') && /[-_.]$/.test(lit)) {
          prefix = lit;
          prefixIdx = i;
          directHashPrefix = true;
          break;
        }
      }
    }
    const allowSingle = Boolean(prefix) || parts.some((p) => getStaticString(p) === '.');

    let hashMap = null;
    let hashPartIdx = -1;
    let nameMap = null;

    for (let i = 0; i < parts.length - 1; i++) {
      const p = unwrapExpr(parts[i]);
      if (!p) continue;
      if (p.type === 'MemberExpression' && p.computed) {
        const objNode = resolveObjectNode(p.object, ctx);
        const hm = extractHexMap(objNode, allowSingle);
        if (hm) {
          hashMap = hm;
          hashPartIdx = i;
        } else {
          const nm = extractNameMap(objNode);
          if (nm) nameMap = nm;
        }
      } else if (p.type === 'LogicalExpression' && p.operator === '||') {
        const left = unwrapExpr(p.left);
        if (left?.type === 'MemberExpression' && left.computed) {
          const nm = extractNameMap(resolveObjectNode(left.object, ctx));
          if (nm) nameMap = nm;
        }
      } else if (p.type === 'ConditionalExpression') {
        const hm = extractConditionalMap(p, isChunkHashValue);
        if (hm) {
          hashMap = hm;
          hashPartIdx = i;
        } else {
          const nm = extractConditionalMap(p, (v) => /^[a-zA-Z0-9_.-]{1,80}$/.test(v));
          if (nm) nameMap = nm;
        }
      }
    }

    if (!hashMap) return;
    let hasNameExprBeforeHash = Boolean(nameMap);
    if (!hasNameExprBeforeHash && prefixIdx >= 0 && hashPartIdx > prefixIdx + 1) {
      for (let i = prefixIdx + 1; i < hashPartIdx; i++) {
        if (getStaticString(parts[i]) === null) {
          hasNameExprBeforeHash = true;
          break;
        }
      }
    }
    const hasDotBeforeHash = parts.some((p) => {
      const s = getStaticString(p);
      return s === '.' || (typeof s === 'string' && s.endsWith('.'));
    });
    const sep = hasDotBeforeHash ? '.' : '';
    for (const [chunkId, hash] of hashMap.entries()) {
      const urlPath =
        directHashPrefix && !hasNameExprBeforeHash
          ? `${prefix}${hash}${suffix}`
          : `${prefix}${nameMap?.get(chunkId) || chunkId}${sep}${hash}${suffix}`;
      if (urlPath.length < 200) discovered.add(urlPath);
    }
  }

  walkAst(program, (node, ctx) => {
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      inspectChunkParts(flattenAdd(node), ctx);
    } else if (node.type === 'TemplateLiteral' && node.expressions?.length > 0) {
      inspectChunkParts(flattenTemplate(node), ctx);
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
