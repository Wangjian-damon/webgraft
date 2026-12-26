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

// Pre-seeded ESTree + JSX + TypeScript child-key table (eliminates polymorphic `for..in` over metadata keys).
// Any unseen future AST node type is discovered dynamically once and cached so zero syntax is ever skipped.
/** @type {Record<string, string[]>} */
export const VISITOR_KEYS = Object.assign(Object.create(null), {
  Program: ['body'],
  Literal: [],
  Identifier: [],
  ThisExpression: [],
  Super: [],
  EmptyStatement: [],
  DebuggerStatement: [],
  BreakStatement: [],
  ContinueStatement: [],
  TemplateElement: [],
  JSXText: [],
  JSXIdentifier: [],
  JSXEmptyExpression: [],
  ExpressionStatement: ['expression'],
  BlockStatement: ['body'],
  ReturnStatement: ['argument'],
  ThrowStatement: ['argument'],
  VariableDeclaration: ['declarations'],
  VariableDeclarator: ['id', 'init'],
  FunctionDeclaration: ['id', 'params', 'body', 'returnType', 'typeParameters'],
  FunctionExpression: ['id', 'params', 'body', 'returnType', 'typeParameters'],
  ArrowFunctionExpression: ['params', 'body', 'returnType', 'typeParameters'],
  CallExpression: ['callee', 'arguments', 'typeArguments', 'typeParameters'],
  NewExpression: ['callee', 'arguments', 'typeArguments', 'typeParameters'],
  MemberExpression: ['object', 'property'],
  ObjectExpression: ['properties'],
  Property: ['key', 'value'],
  ArrayExpression: ['elements'],
  BinaryExpression: ['left', 'right'],
  LogicalExpression: ['left', 'right'],
  AssignmentExpression: ['left', 'right'],
  ConditionalExpression: ['test', 'consequent', 'alternate'],
  SequenceExpression: ['expressions'],
  TemplateLiteral: ['expressions'],
  TaggedTemplateExpression: ['tag', 'quasi'],
  UnaryExpression: ['argument'],
  UpdateExpression: ['argument'],
  AwaitExpression: ['argument'],
  YieldExpression: ['argument'],
  SpreadElement: ['argument'],
  RestElement: ['argument', 'typeAnnotation'],
  AssignmentPattern: ['left', 'right'],
  ObjectPattern: ['properties', 'typeAnnotation'],
  ArrayPattern: ['elements', 'typeAnnotation'],
  ChainExpression: ['expression'],
  ParenthesizedExpression: ['expression'],
  ImportExpression: ['source', 'options'],
  ImportDeclaration: ['specifiers', 'source'],
  ImportSpecifier: ['imported', 'local'],
  ImportDefaultSpecifier: ['local'],
  ImportNamespaceSpecifier: ['local'],
  ExportNamedDeclaration: ['declaration', 'specifiers', 'source'],
  ExportDefaultDeclaration: ['declaration'],
  ExportAllDeclaration: ['source', 'exported'],
  ExportSpecifier: ['local', 'exported'],
  IfStatement: ['test', 'consequent', 'alternate'],
  ForStatement: ['init', 'test', 'update', 'body'],
  ForInStatement: ['left', 'right', 'body'],
  ForOfStatement: ['left', 'right', 'body'],
  WhileStatement: ['test', 'body'],
  DoWhileStatement: ['body', 'test'],
  SwitchStatement: ['discriminant', 'cases'],
  SwitchCase: ['test', 'consequent'],
  TryStatement: ['block', 'handler', 'finalizer'],
  CatchClause: ['param', 'body'],
  LabeledStatement: ['body'],
  WithStatement: ['object', 'body'],
  ClassDeclaration: ['id', 'superClass', 'body', 'decorators'],
  ClassExpression: ['id', 'superClass', 'body', 'decorators'],
  ClassBody: ['body'],
  MethodDefinition: ['key', 'value', 'decorators'],
  PropertyDefinition: ['key', 'value', 'decorators'],
  AccessorProperty: ['key', 'value', 'decorators'],
  Decorator: ['expression'],
  StaticBlock: ['body'],
  JSXElement: ['openingElement', 'children', 'closingElement'],
  JSXOpeningElement: ['name', 'attributes'],
  JSXClosingElement: ['name'],
  JSXAttribute: ['name', 'value'],
  JSXSpreadAttribute: ['argument'],
  JSXSpreadChild: ['expression'],
  JSXExpressionContainer: ['expression'],
  JSXFragment: ['children'],
  JSXMemberExpression: ['object', 'property'],
  TSAsExpression: ['expression', 'typeAnnotation'],
  TSTypeAssertion: ['expression', 'typeAnnotation'],
  TSNonNullExpression: ['expression'],
  TSSatisfiesExpression: ['expression', 'typeAnnotation'],
  TSInstantiationExpression: ['expression', 'typeArguments'],
  TSInterfaceDeclaration: ['id', 'extends', 'body'],
  TSTypeAliasDeclaration: ['id', 'typeAnnotation'],
  TSEnumDeclaration: ['id', 'members'],
  TSEnumMember: ['id', 'initializer'],
  TSModuleDeclaration: ['id', 'body'],
  TSModuleBlock: ['body'],
  TSParameterProperty: ['parameter'],
  TSExportAssignment: ['expression']
});

const NON_CHILD_KEYS = new Set([
  'type',
  'start',
  'end',
  'loc',
  'span',
  'range',
  'raw',
  'name',
  'kind',
  'operator',
  'computed',
  'async',
  'generator',
  'shorthand',
  'method',
  'optional',
  'prefix',
  'static',
  'regex',
  'bigint',
  'directive',
  'sourceType',
  'hashbang'
]);

export function getChildKeys(node) {
  const keys = VISITOR_KEYS[node.type];
  if (keys !== undefined) return keys;
  // Cache all non-metadata keys (the walker loop safely skips null/primitive values),
  // so optional AST child properties that happen to be null on first encounter are never dropped!
  const learned = [];
  for (const k in node) {
    if (!NON_CHILD_KEYS.has(k)) learned.push(k);
  }
  VISITOR_KEYS[node.type] = learned;
  return learned;
}

function walkNoCtx(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) walkNoCtx(node[i], visit);
    return;
  }
  const type = node.type;
  if (!type) return;

  visit(node);

  const keys = VISITOR_KEYS[type] ?? getChildKeys(node);
  for (let i = 0; i < keys.length; i++) {
    const v = node[keys[i]];
    if (!v || typeof v !== 'object') continue;
    if (Array.isArray(v)) {
      for (let j = 0; j < v.length; j++) {
        const item = v[j];
        if (item && typeof item === 'object' && item.type) walkNoCtx(item, visit);
      }
    } else if (v.type) {
      walkNoCtx(v, visit);
    }
  }
}

function walkWithCtx(node, visit, ctx, multi) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) walkWithCtx(node[i], visit, ctx, multi);
    return;
  }
  const type = node.type;
  if (!type) return;

  // Save mutable context fields on the JS call stack (zero heap allocations per node!)
  const prevExport = ctx.exportNode;
  const prevFnName = ctx.fnName;
  const prevFnNode = ctx.fnNode;
  const prevDeclNode = ctx.declNode;
  let pushedStack = false;

  if (type === 'ExportNamedDeclaration' || type === 'ExportDefaultDeclaration') {
    ctx.exportNode = node;
  } else if (
    type === 'VariableDeclarator' &&
    node.id?.type === 'Identifier' &&
    (node.init?.type === 'ArrowFunctionExpression' || node.init?.type === 'FunctionExpression')
  ) {
    ctx.fnName = node.id.name;
    ctx.fnNode = node.init;
    ctx.declNode = node;
  } else if (type === 'MethodDefinition' && node.key) {
    const keyName = getPropertyKeyName(node.key);
    if (keyName) {
      ctx.fnName = keyName;
      ctx.fnNode = node.value;
      ctx.declNode = node;
    }
  } else if (
    type === 'Property' &&
    (node.value?.type === 'ArrowFunctionExpression' || node.value?.type === 'FunctionExpression')
  ) {
    const keyName = getPropertyKeyName(node.key);
    if (keyName) {
      ctx.fnName = keyName;
      ctx.fnNode = node.value;
      ctx.declNode = node;
    }
  } else if (type === 'FunctionDeclaration' || type === 'FunctionExpression' || type === 'ArrowFunctionExpression') {
    const stack = ctx.fnStack;
    if (stack[stack.length - 1] !== node) {
      stack.push(node);
      pushedStack = true;
    }
    ctx.fnName = node.id?.name || ctx.fnName || '';
    ctx.fnNode = node;
  }

  if (multi) {
    for (let vIdx = 0; vIdx < visit.length; vIdx++) {
      visit[vIdx](node, ctx);
    }
  } else {
    visit(node, ctx);
  }

  const keys = VISITOR_KEYS[type] ?? getChildKeys(node);
  for (let i = 0; i < keys.length; i++) {
    const v = node[keys[i]];
    if (!v || typeof v !== 'object') continue;
    if (Array.isArray(v)) {
      for (let j = 0; j < v.length; j++) {
        const item = v[j];
        if (item && typeof item === 'object' && item.type) walkWithCtx(item, visit, ctx, multi);
      }
    } else if (v.type) {
      walkWithCtx(v, visit, ctx, multi);
    }
  }

  if (pushedStack) ctx.fnStack.pop();
  ctx.exportNode = prevExport;
  ctx.fnName = prevFnName;
  ctx.fnNode = prevFnNode;
  ctx.declNode = prevDeclNode;
}

export function walkAst(node, visit, context = null) {
  if (!node || typeof node !== 'object') return;
  if (!context && visit.length <= 1) {
    walkNoCtx(node, visit);
    return;
  }
  const ctx = {
    fnName: context?.fnName || '',
    fnNode: context?.fnNode || undefined,
    declNode: context?.declNode || undefined,
    exportNode: context?.exportNode || undefined,
    fnStack: Array.isArray(context?.fnStack) ? [...context.fnStack] : []
  };
  walkWithCtx(node, visit, ctx, false);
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

export function spanFromNode(node, lineOffsetsOrGetter) {
  if (!node || typeof node.start !== 'number') return undefined;
  const lineOffsets = typeof lineOffsetsOrGetter === 'function' ? lineOffsetsOrGetter() : lineOffsetsOrGetter;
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
