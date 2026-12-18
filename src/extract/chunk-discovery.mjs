import { unwrapExpr, getStaticString, getPropertyKeyName, walkAst } from './ast-utils.mjs';

/**
 * Extract Webpack 4 / Webpack 5 / Rspack / Rsbuild runtime chunk maps such as:
 * - "static/js/" + ({"chunk-commons":"chunk-commons"}[c] || c) + "." + {"chunk-0b94":"9a9f8c25", ...}[c] + ".js"
 * - `static/js/async/${e}.${({483:"a1b2c3d4"})[e]}.js`
 * - "static/js/async/" + e + "." + (483 === e ? "a1b2c3d4" : "e5f6a7b8") + ".js"
 */
export function extractWebpackChunkMaps(program) {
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
