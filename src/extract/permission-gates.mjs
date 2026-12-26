import { KNOWN_API_PREFIX_RE, STATIC_ASSET_EXT_RE, unwrapExpr, unwrapCallee, getStaticString, getPropertyKeyName, walkAst, spanFromNode, snippetFromNode } from './ast-utils.mjs';

const PERMISSION_CALL_NAME_RE =
  /^(?:(?:has|check|verify|can|allow|match|require|validate|assert)(?:Perm|Perms|Permi|Permission|Permissions|Auth|Auths|Authority|Authorities|Access|Privilege|Privileges|Role|Roles|BtnAuth|ButtonAuth|ButtonPermission|MenuAuth|MenuPermission|ResourceAuth|Power|Right|Rights)|usePermission|useAccess|authCheck|permCheck|checkBtnAuth|hasBtnAuth|checkMenuAuth|hasMenuAuth)$/i;
const PERMISSION_COLLECTION_RE =
  /(?:^|[_.$])(perm|perms|permission|permissions|permissionList|permissionKeys|permissionCodes|permissionSet|authList|authCodes|authKeys|authSet|authMap|authority|authorities|accessList|accessCodes|accessMap|privileges|roles|roleCodes|btnAuth|btnPerms|buttonCodes|menuCodes|authorized_menu|authorizedMenu)$/i;
const PERMISSION_MAP_NOISE_KEYS = new Set([
  'token', 'accesstoken', 'refreshtoken', 'idtoken', 'csrftoken', 'bearer', 'cookie', 'cookies',
  'type', 'header', 'headers', 'method', 'url', 'uri', 'host', 'origin', 'status', 'code',
  'loading', 'loaded', 'error', 'err', 'message', 'msg', 'mode', 'enabled', 'disabled',
  'user', 'username', 'userid', 'password', 'passwd', 'pwd', 'secret', 'key', 'redirect',
  'login', 'logout', 'signin', 'signout', 'refresh', 'expire', 'expires', 'expiresat'
]);
const PERMISSION_COMPONENT_RE =
  /^(?:Auth|AuthButton|AuthGuard|AuthWrapper|Access|AccessControl|Permission|PermissionGuard|PermissionButton|Perm|HasPermission|Can|Authorized|Authority|Privilege|RoleGuard|Acl|AclGuard|SecurityGuard|BtnAuth)$/i;
const PERMISSION_PROP_RE =
  /^(?:code|codes|auth|authCode|authKey|authCodes|permission|permissions|permissionCode|permissionKey|permissionKeys|perm|perms|permCode|permKey|authority|authorities|access|btnAuth|btnCode|btnKey|btnPerm|buttonCode|buttonKey|buttonPerm|authBtnKey|v-hasPermi|v-permission|v-auth)$/i;
const EXPLICIT_PERMISSION_PROP_RE =
  /^(?:authCode|authKey|authCodes|permission|permissions|permissionCode|permissionKey|permissionKeys|permCode|permKey|authority|authorities|btnAuth|btnCode|btnKey|btnPerm|buttonCode|buttonKey|buttonPerm|authBtnKey|v-hasPermi|v-permission|v-auth|vHasPermi|vPermission)$/i;
const COMPONENT_ROUTE_PROP_RE = /^(?:customPath|routePath|pagePath|menuPath)$/i;
const PERMISSION_DIRECTIVE_RE = /^(?:permission|permissions|perm|perms|hasPermi|hasPerm|auth|authCode|role|hasRole|access)$/i;
const ROUTE_META_PERM_KEY_RE =
  /^(?:auth|authCode|authKey|authCodes|permission|permissions|perm|perms|permCode|authority|authorities|access|role|roles|menuCode|pageCode|resourceCode)$/i;
const PERMISSION_TABLE_NAME_RE =
  /(?:perm|permission|auth_?code|auth_?key|authority|privilege|acl|btn_?auth|button_?code|access_?code|menu_?code|power_?code)/i;
const PERMISSION_NOISE_WORDS = new Set([
  'true', 'false', 'null', 'undefined', 'none', 'auto', 'default', 'all', 'any',
  'get', 'post', 'put', 'patch', 'delete', 'head', 'options',
  'click', 'change', 'input', 'submit', 'focus', 'blur', 'load', 'error', 'success', 'loading',
  'div', 'span', 'button', 'form', 'table', 'modal', 'drawer', 'page', 'layout', 'index', 'app',
  'string', 'number', 'boolean', 'object', 'array', 'function', 'utf8', 'json', 'text', 'html'
]);

function isPlausiblePermissionCode(raw) {
  if (typeof raw !== 'string') return false;
  const s = raw.trim();
  if (s.length < 2 || s.length > 96) return false;
  if (/\s/.test(s)) return false;
  if (/^https?:\/\//i.test(s) || s.startsWith('//')) return false;
  if (STATIC_ASSET_EXT_RE.test(s)) return false;
  if (PERMISSION_NOISE_WORDS.has(s.toLowerCase())) return false;
  if (/^\d+$/.test(s)) return false;
  return /^[A-Za-z][A-Za-z0-9_.:/-]{1,95}$/.test(s);
}

function isStructuredPermissionCode(raw) {
  if (!isPlausiblePermissionCode(raw)) return false;
  const s = raw.trim();
  // Exclude standard BCP-47 / ISO locale tags like zh_CN, en_US, ja-JP
  if (/^[a-z]{2}[_-][A-Z]{2}$/.test(s)) return false;
  // Colon-delimited (e.g. erp:order:approve, system:user:export)
  if (/^[A-Za-z][A-Za-z0-9_-]*(?::[A-Za-z0-9_*-]+)+$/.test(s)) return true;
  // Dot-delimited permission codes (e.g. order.approve, admin.users.edit)
  if (/^[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z][A-Za-z0-9_-]*)+$/.test(s)) return true;
  // ALL_CAPS underscore/hyphen codes (e.g. BUSINESS_PRODUCTION_EDIT, JOB_RUN_APPROVE)
  if (/^[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)+$/.test(s)) return true;
  // Explicit snake_case / camel_action permission identifiers (e.g. orgMerchant_add, menu_space_prod)
  if (/^[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+$/.test(s) && s.length >= 6) return true;
  return false;
}

export function createPermissionGateCollector({ code = '', filename, gateSource = 'static', lineOffsets, stringConsts, objectConsts, objectConstNodes }) {
  const permissionGates = [];
  const referencedPermTableNames = new Set();
  const seenPermGateKeys = new Set();
  // gateSource supplied by caller
  const pushPermissionGate = ({ code, kind, route = '', element = '', callee = '', astNode = null }) => {
    if (!isPlausiblePermissionCode(code)) return;
    const cleanCode = code.trim();
    const span = spanFromNode(astNode, lineOffsets);
    const dedupeKey = `${cleanCode}|${kind}|${route || element || ''}|${span?.line ?? 0}`;
    if (seenPermGateKeys.has(dedupeKey)) return;
    seenPermGateKeys.add(dedupeKey);
    permissionGates.push({
      code: cleanCode,
      kind,
      route: route || undefined,
      element: element || undefined,
      callee: callee || undefined,
      evidence: {
        chunk: filename,
        source: gateSource,
        span
      }
    });
  };

  const resolvePermValueNodes = (rawNode, out = [], depth = 0) => {
    const n = unwrapExpr(rawNode);
    if (!n || depth > 4) return out;
    if (n.type === 'Literal' && typeof n.value === 'string') {
      out.push({ code: n.value, astNode: n });
      return out;
    }
    if (n.type === 'TemplateLiteral' && n.expressions.length === 0) {
      const s = n.quasis[0]?.value?.cooked ?? n.quasis[0]?.value?.raw ?? '';
      if (s) out.push({ code: s, astNode: n });
      return out;
    }
    if (n.type === 'ArrayExpression') {
      for (const el of n.elements || []) resolvePermValueNodes(el, out, depth + 1);
      return out;
    }
    if (n.type === 'Identifier' && stringConsts.has(n.name)) {
      out.push({ code: stringConsts.get(n.name), astNode: n });
      return out;
    }
    if (n.type === 'MemberExpression' && !n.computed && n.object?.type === 'Identifier') {
      const objName = n.object.name;
      const propName = getPropertyKeyName(n.property);
      if (objName && propName && objectConsts.has(objName)) {
        referencedPermTableNames.add(objName);
        const val = objectConsts.get(objName).get(propName);
        if (typeof val === 'string') out.push({ code: val, astNode: n });
      }
      return out;
    }
    if (n.type === 'LogicalExpression' && (n.operator === '||' || n.operator === '&&')) {
      resolvePermValueNodes(n.left, out, depth + 1);
      resolvePermValueNodes(n.right, out, depth + 1);
      return out;
    }
    if (n.type === 'ConditionalExpression') {
      resolvePermValueNodes(n.consequent, out, depth + 1);
      resolvePermValueNodes(n.alternate, out, depth + 1);
    }
    return out;
  };

  const getCalleeTerminalName = (rawCallee) => {
    const c = unwrapCallee(rawCallee);
    if (!c) return '';
    if (c.type === 'Identifier') return c.name;
    if (c.type === 'MemberExpression' && !c.computed) return getPropertyKeyName(c.property) || '';
    return '';
  };

  // Lexically scoped Vue 3 directive bindings: scopeKey -> Map<varName, directiveName | null (shadowed)>
  const scopedDirectiveVars = new Map();
  const collectPatternNames = (pat, out = new Set()) => {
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
  };
  const fnParamNameCache = new WeakMap();
  const getFnParamNameSet = (fn) => {
    if (!fn || typeof fn !== 'object') return null;
    if (fnParamNameCache.has(fn)) return fnParamNameCache.get(fn);
    const names = new Set();
    for (const p of fn.params || []) collectPatternNames(p, names);
    fnParamNameCache.set(fn, names);
    return names;
  };
  const recordScopedDirectiveVar = (scopeKey, varName, dirNameOrNull) => {
    if (!scopeKey || !varName) return;
    if (!scopedDirectiveVars.has(scopeKey)) scopedDirectiveVars.set(scopeKey, new Map());
    scopedDirectiveVars.get(scopeKey).set(varName, dirNameOrNull);
  };
  const lookupScopedDirectiveVar = (ctx, varName) => {
    const fnStack = ctx?.fnStack || [];
    for (let i = fnStack.length - 1; i >= 0; i--) {
      const fn = fnStack[i];
      const map = scopedDirectiveVars.get(fn);
      if (map && map.has(varName)) return map.get(varName);
      if (getFnParamNameSet(fn)?.has(varName)) return null;
    }
    const progMap = scopedDirectiveVars.get('program');
    return progMap && progMap.has(varName) ? progMap.get(varName) : undefined;
  };

  const VUE_RESOLVE_DIRECTIVE_RE = /^_?resolveDirective(?:\$\d+)?$/;
  const VUE_WITH_DIRECTIVES_RE = /^_?withDirectives(?:\$\d+)?$/;

  const visit = (node, ctx) => {
    // Track lexically scoped Vue 3 directive bindings: const r = resolveDirective('hasPermi') / _resolveDirective('hasPermi') / const r = e('hasPermi')
    // Any other local declaration (including destructured/rest patterns) records `null` to shadow outer bindings cleanly.
    if (node.type === 'VariableDeclarator' && node.id) {
      const scopeKey = ctx?.fnStack?.[ctx.fnStack.length - 1] || 'program';
      if (node.id.type === 'Identifier') {
        let matchedDir = null;
        if (node.init) {
          const init = unwrapExpr(node.init);
          if (init?.type === 'CallExpression' && (init.arguments || []).length === 1) {
            const argStr = getStaticString(init.arguments[0]);
            const cleanDir = argStr ? argStr.replace(/^v-/, '').split(/[.:]/)[0] : '';
            if (cleanDir && PERMISSION_DIRECTIVE_RE.test(cleanDir)) {
              const calleeName = getCalleeTerminalName(init.callee) || '';
              if (calleeName && (VUE_RESOLVE_DIRECTIVE_RE.test(calleeName) || calleeName.length <= 2)) {
                matchedDir = cleanDir;
              }
            }
          }
        }
        recordScopedDirectiveVar(scopeKey, node.id.name, matchedDir);
      } else {
        for (const name of collectPatternNames(node.id)) {
          recordScopedDirectiveVar(scopeKey, name, null);
        }
      }
    }

    // 1. Permission check CallExpressions: hasPermission('...'), (0, a.hasPermission)('...'), checkAuth([...]), permissions.includes('...'), withDirectives(...)
    if (node.type === 'CallExpression') {
      const callee = unwrapCallee(node.callee);
      const args = node.arguments || [];
      const terminal = getCalleeTerminalName(callee);

      if (terminal && PERMISSION_CALL_NAME_RE.test(terminal) && args.length > 0) {
        const vals = [];
        resolvePermValueNodes(args[0], vals);
        // Handle 2-arg form like checkPermission(userPerms, 'KEY')
        if (vals.length === 0 && args[1]) resolvePermValueNodes(args[1], vals);
        for (const v of vals) {
          pushPermissionGate({
            code: v.code,
            kind: 'call',
            element: ctx.fnName || '',
            callee: terminal,
            astNode: node
          });
        }
      }

      // permissions.includes('KEY') / perms.has('KEY') / authList.indexOf('KEY')
      if (
        callee?.type === 'MemberExpression' &&
        !callee.computed &&
        /^(?:includes|has|indexOf|contains)$/i.test(terminal) &&
        args.length > 0
      ) {
        const objSnippet = snippetFromNode(code, callee.object, 80);
        if (PERMISSION_COLLECTION_RE.test(objSnippet)) {
          const vals = resolvePermValueNodes(args[0]);
          for (const v of vals) {
            pushPermissionGate({
              code: v.code,
              kind: 'collection-check',
              element: ctx.fnName || '',
              callee: `${objSnippet}.${terminal}`,
              astNode: node
            });
          }
        }
      }

      // Compiled React jsx(Auth, { code: 'KEY' }) / createElement(Access, { permission: 'KEY' })
      if (
        /^(?:jsx|jsxs|jsxDEV|createElement|h|_c|_createVNode|_createBlock)$/.test(terminal) &&
        args.length >= 2 &&
        args[1]?.type === 'ObjectExpression'
      ) {
        const compName = getCalleeTerminalName(args[0]) || (args[0]?.type === 'Literal' ? String(args[0].value || '') : '');
        const isPermComp = Boolean(compName && PERMISSION_COMPONENT_RE.test(compName));
        let siblingRoute = '';
        for (const prop of args[1].properties || []) {
          if (prop.type !== 'Property') continue;
          const pk = getPropertyKeyName(prop.key);
          if (pk && COMPONENT_ROUTE_PROP_RE.test(pk)) {
            const rv = getStaticString(prop.value);
            if (rv && !/\s/.test(rv) && rv.length <= 160) {
              siblingRoute = rv;
              break;
            }
          }
        }
        for (const prop of args[1].properties || []) {
          if (prop.type !== 'Property') continue;
          const pk = getPropertyKeyName(prop.key);
          if (!pk) continue;
          if ((isPermComp && PERMISSION_PROP_RE.test(pk)) || EXPLICIT_PERMISSION_PROP_RE.test(pk)) {
            const vals = resolvePermValueNodes(prop.value);
            for (const v of vals) {
              pushPermissionGate({
                code: v.code,
                kind: 'component',
                route: siblingRoute,
                element: compName || ctx.fnName || '',
                callee: pk,
                astNode: prop
              });
            }
          }
        }
      }

      // Vue 3 compiled withDirectives/_withDirectives(vnode, [[resolveDirective('permission'), 'KEY']]) — including minified callee names
      if (
        args.length >= 2 &&
        args[1]?.type === 'ArrayExpression' &&
        terminal &&
        (VUE_WITH_DIRECTIVES_RE.test(terminal) || terminal.length <= 2)
      ) {
        for (const tuple of args[1].elements || []) {
          if (tuple?.type !== 'ArrayExpression' || (tuple.elements || []).length < 2) continue;
          const dirExpr = tuple.elements[0];
          const dirVal = tuple.elements[1];
          let dirName = '';
          if (dirExpr?.type === 'CallExpression' && (dirExpr.arguments || []).length === 1) {
            const dirCallee = getCalleeTerminalName(dirExpr.callee) || '';
            if (dirCallee && (VUE_RESOLVE_DIRECTIVE_RE.test(dirCallee) || dirCallee.length <= 2)) {
              dirName = (getStaticString(dirExpr.arguments[0]) || '').replace(/^v-/, '').split(/[.:]/)[0];
            }
          } else if (dirExpr?.type === 'Identifier') {
            const scopedDir = lookupScopedDirectiveVar(ctx, dirExpr.name);
            if (typeof scopedDir === 'string') {
              dirName = scopedDir;
            } else if (scopedDir === undefined && /^_?directive_/i.test(dirExpr.name)) {
              dirName = dirExpr.name.replace(/^_?directive_?/i, '');
            }
          }
          if (dirName && PERMISSION_DIRECTIVE_RE.test(dirName)) {
            for (const v of resolvePermValueNodes(dirVal)) {
              pushPermissionGate({
                code: v.code,
                kind: 'directive',
                element: ctx.fnName || '',
                callee: `v-${dirName}`,
                astNode: tuple
              });
            }
          }
        }
      }
    }

    // 1b. Compiled Vue 2 render directives on ANY ObjectExpression (works even when _c is minified to a/t/e):
    // e.g. a("el-button", { directives: [{ name: "hasPermi", rawName: "v-hasPermi.any", value: ["monitor:job:add"] }] })
    if (node.type === 'ObjectExpression') {
      for (const prop of node.properties || []) {
        if (prop.type !== 'Property') continue;
        if (getPropertyKeyName(prop.key) !== 'directives' || prop.value?.type !== 'ArrayExpression') continue;
        for (const dirEl of prop.value.elements || []) {
          if (dirEl?.type !== 'ObjectExpression') continue;
          let dirPrimaryName = '';
          let dirRawName = '';
          let dirValNode = null;
          for (const dp of dirEl.properties || []) {
            if (dp.type !== 'Property') continue;
            const dpk = getPropertyKeyName(dp.key);
            if (dpk === 'name') {
              const s = getStaticString(dp.value);
              if (s) dirPrimaryName = s;
            } else if (dpk === 'rawName') {
              const s = getStaticString(dp.value);
              if (s) dirRawName = s;
            } else if (dpk === 'value') {
              dirValNode = dp.value;
            }
          }
          const rawCandidate = dirPrimaryName || dirRawName;
          const cleanDirName = rawCandidate.replace(/^v-/, '').split(/[.:]/)[0];
          if (cleanDirName && PERMISSION_DIRECTIVE_RE.test(cleanDirName) && dirValNode) {
            for (const v of resolvePermValueNodes(dirValNode)) {
              pushPermissionGate({
                code: v.code,
                kind: 'directive',
                element: ctx.fnName || '',
                callee: dirRawName || dirPrimaryName,
                astNode: dirEl
              });
            }
          }
        }
      }
    }

    // 2. JSX elements (in --repo / TSX / JSX): <Auth code="KEY" />, <Button v-permission="KEY" />
    if (node.type === 'JSXOpeningElement') {
      const compName =
        node.name?.type === 'JSXIdentifier'
          ? node.name.name
          : node.name?.type === 'JSXMemberExpression'
            ? node.name.property?.name || ''
            : '';
      const isPermComp = Boolean(compName && PERMISSION_COMPONENT_RE.test(compName));
      let siblingRoute = '';
      for (const attr of node.attributes || []) {
        if (attr.type !== 'JSXAttribute') continue;
        const attrName = attr.name?.name || '';
        if (attrName && COMPONENT_ROUTE_PROP_RE.test(attrName)) {
          const valNode = attr.value?.type === 'JSXExpressionContainer' ? attr.value.expression : attr.value;
          const rv = getStaticString(valNode);
          if (rv && !/\s/.test(rv) && rv.length <= 160) {
            siblingRoute = rv;
            break;
          }
        }
      }
      for (const attr of node.attributes || []) {
        if (attr.type !== 'JSXAttribute') continue;
        const attrName = attr.name?.name || (attr.name?.namespace ? `${attr.name.namespace.name}:${attr.name.name?.name}` : '');
        if (!attrName) continue;
        if ((isPermComp && PERMISSION_PROP_RE.test(attrName)) || EXPLICIT_PERMISSION_PROP_RE.test(attrName)) {
          const valNode = attr.value?.type === 'JSXExpressionContainer' ? attr.value.expression : attr.value;
          for (const v of resolvePermValueNodes(valNode)) {
            pushPermissionGate({
              code: v.code,
              kind: 'component',
              route: siblingRoute,
              element: compName || ctx.fnName || '',
              callee: attrName,
              astNode: attr
            });
          }
        }
      }
    }

    // 3. Member lookup on explicit permission map: authMap['BUSINESS_PRODUCTION_EDIT'] / permissions['KEY']
    if (
      node.type === 'MemberExpression' &&
      node.computed &&
      node.property?.type === 'Literal' &&
      typeof node.property.value === 'string'
    ) {
      const objSnippet = snippetFromNode(code, node.object, 80);
      const propKeyLower = node.property.value.trim().toLowerCase();
      if (PERMISSION_COLLECTION_RE.test(objSnippet) && !PERMISSION_MAP_NOISE_KEYS.has(propKeyLower)) {
        pushPermissionGate({
          code: node.property.value,
          kind: 'map-lookup',
          element: ctx.fnName || '',
          callee: objSnippet,
          astNode: node
        });
      }
    }

    // 4. Route config objects with path (absolute or nested relative) + meta.{auth|permission|authority|roles|pageCode|menuCode}
    if (node.type === 'ObjectExpression') {
      let routePath = '';
      let metaObj = null;
      let hasRouteMarker = false;
      const directPermProps = [];
      for (const prop of node.properties || []) {
        if (prop.type !== 'Property') continue;
        const k = getPropertyKeyName(prop.key);
        if (!k) continue;
        if (k === 'path') {
          const sv = getStaticString(prop.value);
          if (sv && !/\s/.test(sv) && sv.length <= 160) routePath = sv;
        } else if (k === 'meta' && prop.value?.type === 'ObjectExpression') {
          metaObj = prop.value;
          hasRouteMarker = true;
        } else if (k === 'component' || k === 'element' || k === 'redirect' || k === 'children') {
          hasRouteMarker = true;
        } else if (ROUTE_META_PERM_KEY_RE.test(k)) {
          directPermProps.push({ key: k, prop });
        }
      }
      if (routePath && hasRouteMarker) {
        if (metaObj) {
          for (const mp of metaObj.properties || []) {
            if (mp.type !== 'Property') continue;
            const mk = getPropertyKeyName(mp.key);
            if (!mk || !ROUTE_META_PERM_KEY_RE.test(mk)) continue;
            for (const v of resolvePermValueNodes(mp.value)) {
              pushPermissionGate({
                code: v.code,
                kind: 'route-meta',
                route: routePath,
                callee: `meta.${mk}`,
                astNode: mp
              });
            }
          }
        }
        for (const dp of directPermProps) {
          for (const v of resolvePermValueNodes(dp.prop.value)) {
            pushPermissionGate({
              code: v.code,
              kind: 'route-meta',
              route: routePath,
              callee: dp.key,
              astNode: dp.prop
            });
          }
        }
      }
    }
  };

  const finalize = () => {
    // 5. Permission constant tables (named like PERMISSIONS/AUTH_CODES, or homogeneous minified tables referenced in a permission check)
    for (const [objName, propMap] of objectConsts.entries()) {
      if (!objectConstNodes.has(objName)) continue; // Skip cross-file imported objects (owned by exporting module)
      const isNamedPermTable = PERMISSION_TABLE_NAME_RE.test(objName);
      const isReferencedTable = referencedPermTableNames.has(objName);
      if (!isNamedPermTable && !isReferencedTable) continue;
      const nodeMap = objectConstNodes.get(objName);
      const entries = [...propMap.entries()].filter(
        ([, val]) => typeof val === 'string' && !KNOWN_API_PREFIX_RE.test(val) && !val.startsWith('/')
      );
      if (entries.length === 0) continue;

      if (isNamedPermTable) {
        for (const [propKey, val] of entries) {
          pushPermissionGate({
            code: val,
            kind: 'constant-table',
            element: `${objName}.${propKey}`,
            astNode: nodeMap?.get(propKey) || null
          });
        }
        continue;
      }

      // For unnamed / general objects referenced in hasPermission(obj.KEY), avoid flooding FPs from mixed bags
      // (e.g. { PERM_EDIT: 'order:edit', STATUS_OPEN: 'open', THEME_DARK: 'dark', LOCALE: 'zh_CN' }):
      // emit the whole table ONLY if >=80% of its values are structured permission codes (minified perm table);
      // otherwise only emit keys whose own property name matches PERMISSION_TABLE_NAME_RE with a structured code.
      const structuredCount = entries.filter(([, val]) => isStructuredPermissionCode(val)).length;
      const isHomogeneousPermTable = entries.length >= 2 && structuredCount / entries.length >= 0.8;
      for (const [propKey, val] of entries) {
        if (isHomogeneousPermTable || (PERMISSION_TABLE_NAME_RE.test(propKey) && isStructuredPermissionCode(val))) {
          pushPermissionGate({
            code: val,
            kind: 'constant-table',
            element: `${objName}.${propKey}`,
            astNode: nodeMap?.get(propKey) || null
          });
        }
      }
    }
    return permissionGates;
  };

  return { visit, finalize };
}

export function extractPermissionGates(params) {
  const collector = createPermissionGateCollector(params);
  walkAst(params.program, collector.visit);
  return collector.finalize();
}
