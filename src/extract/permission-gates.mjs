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

export function extractPermissionGates({ program, code = '', filename, gateSource = "static", lineOffsets, stringConsts, objectConsts, objectConstNodes }) {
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

  walkAst(program, (node, ctx) => {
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
          // Vue 2 render function directives: { directives: [{ name: 'permission', value: 'KEY' }] }
          if (pk === 'directives' && prop.value?.type === 'ArrayExpression') {
            for (const dirEl of prop.value.elements || []) {
              if (dirEl?.type !== 'ObjectExpression') continue;
              let dirName = '';
              let dirValNode = null;
              for (const dp of dirEl.properties || []) {
                if (dp.type !== 'Property') continue;
                const dpk = getPropertyKeyName(dp.key);
                if (dpk === 'name' || dpk === 'rawName') dirName = getStaticString(dp.value) || '';
                if (dpk === 'value') dirValNode = dp.value;
              }
              if (dirName && PERMISSION_DIRECTIVE_RE.test(dirName.replace(/^v-/, '')) && dirValNode) {
                for (const v of resolvePermValueNodes(dirValNode)) {
                  pushPermissionGate({
                    code: v.code,
                    kind: 'directive',
                    element: compName || ctx.fnName || '',
                    callee: dirName,
                    astNode: dirEl
                  });
                }
              }
            }
          }
        }
      }

      // Vue 3 compiled withDirectives(vnode, [[resolveDirective('permission'), 'KEY']])
      if (terminal === 'withDirectives' && args[1]?.type === 'ArrayExpression') {
        for (const tuple of args[1].elements || []) {
          if (tuple?.type !== 'ArrayExpression' || (tuple.elements || []).length < 2) continue;
          const dirExpr = tuple.elements[0];
          const dirVal = tuple.elements[1];
          let dirName = '';
          if (dirExpr?.type === 'CallExpression' && getCalleeTerminalName(dirExpr.callee) === 'resolveDirective') {
            dirName = getStaticString(dirExpr.arguments?.[0]) || '';
          } else if (dirExpr?.type === 'Identifier') {
            dirName = dirExpr.name.replace(/^_?directive_?/i, '');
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
  });

  // 5. Permission constant tables (named like PERMISSIONS/AUTH_CODES or directly referenced in a permission check)
  for (const [objName, propMap] of objectConsts.entries()) {
    if (!PERMISSION_TABLE_NAME_RE.test(objName) && !referencedPermTableNames.has(objName)) continue;
    const nodeMap = objectConstNodes.get(objName);
    for (const [propKey, val] of propMap.entries()) {
      if (typeof val !== 'string' || KNOWN_API_PREFIX_RE.test(val) || val.startsWith('/')) continue;
      pushPermissionGate({
        code: val,
        kind: 'constant-table',
        element: `${objName}.${propKey}`,
        astNode: nodeMap?.get(propKey) || null
      });
    }
  }
  return permissionGates;
}
