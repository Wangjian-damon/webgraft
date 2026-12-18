export const KNOWN_API_PREFIX_RE = /^\/(?:api|rest|rpc|trpc|gateway|open-?api|v\d+)(?:\/|$)|^\/[a-zA-Z0-9_-]+\/(?:api|gateway)(?:\/|$)/i;
export const STATIC_ASSET_EXT_RE = /\.(css|scss|less|js|mjs|cjs|png|jpe?g|svg|gif|webp|woff2?|ttf|eot|ico|html?|map|mp4|mp3|pdf|wasm|md|txt|xml)$/i;

export function unwrapExpr(node) {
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

export function unwrapCallee(node) {
  let cur = unwrapExpr(node);
  while (cur && cur.type === 'SequenceExpression' && Array.isArray(cur.expressions) && cur.expressions.length > 0) {
    cur = unwrapExpr(cur.expressions[cur.expressions.length - 1]);
  }
  return cur;
}

export function getStaticString(rawNode) {
  const node = unwrapExpr(rawNode);
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && (!node.expressions || node.expressions.length === 0)) {
    return node.quasis?.[0]?.value?.cooked ?? node.quasis?.[0]?.value?.raw ?? null;
  }
  return null;
}

export function getPropertyKeyName(prop) {
  if (!prop) return null;
  if (prop.type === 'Identifier') return prop.name;
  if (prop.type === 'Literal' && (typeof prop.value === 'string' || typeof prop.value === 'number')) {
    return String(prop.value);
  }
  return null;
}

export function getCalleeName(callee) {
  if (!callee) return '';
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && !callee.computed) {
    const prop = getPropertyKeyName(callee.property);
    if (prop) return prop;
  }
  return '';
}

export function getCalleeObjectName(callee) {
  if (!callee || callee.type !== 'MemberExpression' || callee.computed) return '';
  const obj = unwrapExpr(callee.object);
  if (obj?.type === 'Identifier') return obj.name;
  if (obj?.type === 'MemberExpression' && !obj.computed) {
    return getPropertyKeyName(obj.property) || '';
  }
  return '';
}

export function walkAst(node, visit, context = { fnName: '' }) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visit, context);
    return;
  }
  if (!node.type) return;

  let nextContext = context;
  if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration') {
    nextContext = { ...context, exportNode: node };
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
  } else if (
    node.type === 'FunctionDeclaration' ||
    node.type === 'FunctionExpression' ||
    node.type === 'ArrowFunctionExpression'
  ) {
    const prevStack = context.fnStack || [];
    const nextStack = prevStack[prevStack.length - 1] === node ? prevStack : [...prevStack, node];
    const fnName = node.id?.name || context.fnName || '';
    nextContext = { ...context, fnName, fnNode: node, fnStack: nextStack };
  }

  visit(node, nextContext);

  for (const k in node) {
    if (k === 'start' || k === 'end' || k === 'loc' || k === 'span' || k === 'type') continue;
    const v = node[k];
    if (v && typeof v === 'object') {
      if (Array.isArray(v)) {
        for (let i = 0; i < v.length; i++) {
          const item = v[i];
          if (item && typeof item === 'object') walkAst(item, visit, nextContext);
        }
      } else if (v.type) {
        walkAst(v, visit, nextContext);
      }
    }
  }
}

export function buildLineOffsets(code) {
  const offsets = [0];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) offsets.push(i + 1);
  }
  return offsets;
}

export function offsetToLineCol(lineOffsets, offset) {
  const pos = Math.max(0, Number(offset) || 0);
  let lo = 0;
  let hi = lineOffsets.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (lineOffsets[mid] <= pos) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, col: pos - lineOffsets[lo] + 1 };
}

export function spanFromNode(node, lineOffsets) {
  if (!node || typeof node.start !== 'number') return undefined;
  const start = node.start;
  const end = typeof node.end === 'number' ? node.end : start;
  const { line, col } = offsetToLineCol(lineOffsets, start);
  return { start, end, line, col };
}

export function snippetFromNode(code, node, maxLen = 160) {
  if (!node || typeof node.start !== 'number' || typeof node.end !== 'number') return '';
  const raw = code.slice(node.start, Math.min(node.end, node.start + maxLen + 40)).replace(/\s+/g, ' ').trim();
  return raw.length > maxLen ? `${raw.slice(0, maxLen - 1)}…` : raw;
}
