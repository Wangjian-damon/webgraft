const READ_VERBS = new Set([
  'get', 'query', 'list', 'search', 'find', 'fetch', 'lookup', 'select',
  'count', 'check', 'validate', 'verify', 'preview', 'load', 'read',
  'show', 'view', 'describe', 'export', 'download', 'whoami'
]);

const READ_NOUNS = new Set([
  'detail', 'details', 'info', 'summary', 'overview', 'stat', 'stats',
  'tree', 'options', 'page', 'paged', 'initial', 'bootstrap', 'meta', 'metadata',
  'i18n', 'locale'
]);

const DANGEROUS_VERBS = new Set([
  'delete', 'del', 'remove', 'rm', 'drop', 'purge', 'destroy', 'wipe', 'truncate',
  'refund', 'pay', 'charge', 'transfer', 'payout', 'withdraw',
  'ban', 'revoke', 'reset', 'kill', 'terminate', 'force',
  'rotate', 'regenerate', 'invalidate', 'suspend', 'impersonate',
  'deactivate', 'decommission', 'flush'
]);

const WRITE_VERBS = new Set([
  'create', 'add', 'new', 'insert', 'save', 'update', 'edit', 'modify', 'set',
  'put', 'patch', 'upsert', 'approve', 'reject', 'cancel', 'submit', 'commit',
  'publish', 'unpublish', 'archive', 'unarchive', 'sync', 'import', 'upload',
  'assign', 'unassign', 'enable', 'disable', 'toggle', 'bind', 'unbind',
  'start', 'stop', 'pause', 'resume', 'restart', 'reload', 'provision', 'reconcile',
  'send', 'notify', 'push', 'dispatch', 'trigger', 'exec', 'execute', 'run',
  'invoke', 'dial', 'hangup', 'login', 'logout', 'signin', 'signout', 'register',
  'grant', 'close', 'open', 'reopen', 'lock', 'unlock', 'move', 'copy', 'clone',
  'merge', 'split', 'retry', 'redo', 'rollback', 'restore', 'migrate', 'promote',
  'mint', 'enroll', 'fork', 'rebase', 'acknowledge', 'resolve', 'escalate'
]);

// Generic framework callback names (e.g. RTK Query `builder.mutation({ query: ... })`)
// must NEVER downgrade a mutating POST to READ_POST based on callback name alone.
const GENERIC_CALLBACK_SYMBOLS = new Set([
  'query', 'queryfn', 'fetcher', 'fetch', 'loader', 'load', 'get',
  'handler', 'request', 'req', 'fn', 'func', 'call', 'default',
  'anonymous', 'action'
]);

// Verbs that strongly signal mutation when found on a GET/HEAD/OPTIONS endpoint
const GET_CONFLICT_WRITE_VERBS = new Set([
  'set', 'update', 'edit', 'modify', 'save', 'create', 'add', 'insert', 'upsert',
  'approve', 'reject', 'cancel', 'submit', 'commit', 'publish', 'unpublish',
  'archive', 'unarchive', 'sync', 'import', 'upload', 'assign', 'unassign',
  'enable', 'disable', 'toggle', 'bind', 'unbind', 'start', 'stop', 'pause',
  'resume', 'restart', 'send', 'notify', 'push', 'dispatch', 'trigger',
  'exec', 'execute', 'run', 'grant', 'rollback', 'dial', 'hangup',
  'lock', 'unlock', 'clean', 'clear',
  ...DANGEROUS_VERBS
]);

// Sensitive nouns only escalate to DANGEROUS_WRITE when paired with a mutating verb or destructive HTTP method
const CREDENTIAL_NOUNS = new Set([
  'password', 'passwd', 'pwd', 'paypwd', 'secret', 'secrets', 'credential', 'credentials',
  'apikey', 'captcha', 'verifycode', 'otp', 'pin', 'smscode'
]);
const FINANCIAL_NOUNS = new Set([
  'pay', 'payment', 'payout', 'wallet', 'refund', 'charge', 'transfer', 'withdraw',
  'billing', 'balance', 'bank', 'fund', 'money', 'amount', 'cashier'
]);
const IDENTITY_NOUNS = new Set([
  'idcard', 'ssn', 'passport', 'kyc', 'certificate', 'license', 'phone', 'mobile'
]);
const PRIVILEGE_NOUNS = new Set([
  'role', 'roles', 'permission', 'permissions', 'perm', 'perms', 'privilege', 'acl', 'authz'
]);
const SENSITIVE_NOUNS = new Set([...CREDENTIAL_NOUNS, ...PRIVILEGE_NOUNS]);

const VERIFY_READ_VERBS = new Set(['verify', 'validate', 'check']);
// Only nouns that unambiguously make "pay" a non-mutating qualifier (never "order", which makes "payOrder" a payment mutation!)
const PAY_MODIFIER_FOLLOWERS = new Set([
  'pwd', 'password', 'passwd', 'code', 'status', 'info', 'config', 'channel', 'record', 'log', 'logs', 'list', 'detail'
]);
const BATCH_TOKENS = new Set(['batch', 'bulk', 'mass', 'all', 'import', 'sync', 'migrate']);

const TOKEN_NOUNS = new Set([
  'token', 'tokens', 'jwt', 'jwttoken', 'accesstoken', 'authtoken', 'csrftoken', 'refreshtoken'
]);

export function splitIdentifierWords(str) {
  return String(str || '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

const RPC_GATEWAY_PATH_VERBS = new Set(['dispatch', 'invoke']);
const RPC_EXPLICIT_ACTION_PREFIX_RE = /^(?:method|action|cmd|op|operation|act|func|command)=/i;

/**
 * Detailed safety classification with verb semantics, HTTP-method conflict detection
 * (fail-closed on GET + mutating verb), and transparent safetyEvidence.
 */
export function classifySafetyDetailed({
  method,
  pathTemplate,
  symbolName = '',
  operationName = '',
  actionKey = '',
  graphqlType = '',
  evidence = [],
  span = undefined
}) {
  const m = String(method || 'GET').toUpperCase();
  const rawActionKey = String(actionKey || '').trim();
  const actionVal = rawActionKey
    ? rawActionKey.includes('=')
      ? rawActionKey.split('=').slice(1).join('=')
      : rawActionKey
    : '';
  const rawPathWords = splitIdentifierWords(pathTemplate);
  // Only ignore generic RPC gateway dispatcher words (`dispatch`, `invoke`) when an explicit RPC
  // action discriminator (method=/action=/cmd=/op=/...) is present — NEVER strip `execute`/`run`
  // or strip on `service=` params so mutating job runners stay fail-closed!
  const isExplicitRpcGatewayAction = Boolean(
    actionVal && (!rawActionKey.includes('=') || RPC_EXPLICIT_ACTION_PREFIX_RE.test(rawActionKey))
  );
  const pathWords = isExplicitRpcGatewayAction
    ? rawPathWords.filter((w) => !RPC_GATEWAY_PATH_VERBS.has(w))
    : rawPathWords;
  const symbolWords = splitIdentifierWords(`${symbolName} ${operationName} ${actionVal}`);
  // Include adjacent bigrams per stream (e.g. id_card -> idcard, verify_code -> verifycode, api_key -> apikey, pay_pwd -> paypwd)
  const withBigrams = (arr) => {
    const out = [...arr];
    for (let i = 0; i < arr.length - 1; i++) {
      out.push(`${arr[i]}${arr[i + 1]}`);
    }
    return out;
  };
  const pathTokens = withBigrams(pathWords);
  const symbolTokens = withBigrams(symbolWords);
  const words = [...pathWords, ...symbolWords];
  const allTokens = [...pathTokens, ...symbolTokens];
  const staticOnly = !evidence.includes('runtime') && !evidence.includes('openapi');

  const symClean = String(symbolName || '').trim().toLowerCase();
  const effectiveSymbolForRead = GENERIC_CALLBACK_SYMBOLS.has(symClean) ? '' : symbolName;
  const readSymbolWords = splitIdentifierWords(`${effectiveSymbolForRead} ${operationName} ${actionVal}`);
  const readWords = [...pathWords, ...readSymbolWords];

  const unique = (arr) => [...new Set(arr)];
  const readVerbs = unique(readWords.filter((w) => READ_VERBS.has(w)));
  const readNouns = unique(readWords.filter((w) => READ_NOUNS.has(w)));
  const verifyVerbs = unique(readWords.filter((w) => VERIFY_READ_VERBS.has(w)));

  // Context-aware dangerous verb extraction: "pay" modifying "pwd"/"info"/"status" or preceded by "verify/check"
  // (e.g. verify_pay_pwd) is a qualifier noun, NOT a payment-execution mutation verb!
  const isContextualPayQualifier = (tokenStream, idx) => {
    if (tokenStream[idx] !== 'pay') return false;
    const next = tokenStream[idx + 1] || '';
    const prev = tokenStream[idx - 1] || '';
    if (PAY_MODIFIER_FOLLOWERS.has(next)) return true;
    if (VERIFY_READ_VERBS.has(prev) || READ_VERBS.has(prev)) return true;
    return false;
  };
  const collectDangerousVerbs = (stream) =>
    stream.filter((w, i) => DANGEROUS_VERBS.has(w) && !isContextualPayQualifier(stream, i));
  const collectGetConflictWriteVerbs = (stream) =>
    stream.filter((w, i) => GET_CONFLICT_WRITE_VERBS.has(w) && !isContextualPayQualifier(stream, i));

  const dangerousVerbs = unique([...collectDangerousVerbs(pathWords), ...collectDangerousVerbs(symbolWords)]);
  const writeVerbs = unique(words.filter((w) => WRITE_VERBS.has(w)));
  const getConflictWriteVerbs = unique([
    ...collectGetConflictWriteVerbs(pathWords),
    ...collectGetConflictWriteVerbs(symbolWords)
  ]);
  const sensitiveNouns = unique(allTokens.filter((w) => SENSITIVE_NOUNS.has(w)));
  const credentialNouns = unique(allTokens.filter((w) => CREDENTIAL_NOUNS.has(w)));
  const financialNouns = unique(allTokens.filter((w) => FINANCIAL_NOUNS.has(w)));
  const identityNouns = unique(allTokens.filter((w) => IDENTITY_NOUNS.has(w)));
  const privilegeNouns = unique(allTokens.filter((w) => PRIVILEGE_NOUNS.has(w)));
  const tokenNouns = unique(allTokens.filter((w) => TOKEN_NOUNS.has(w)));
  const batchTokens = unique(words.filter((w) => BATCH_TOKENS.has(w)));

  const source =
    symbolWords.length > 0 && pathWords.length > 0
      ? 'path+symbol'
      : symbolWords.length > 0
        ? 'symbol'
        : 'path';

  const tokenSourceOf = (tok) => {
    const inPath = pathTokens.includes(tok);
    const inSym = symbolTokens.includes(tok);
    if (inPath && inSym) return 'path+symbol';
    return inSym ? 'symbol' : 'path';
  };

  const buildSafetyAxes = (safety, ruleId, matchedTokens) => {
    const rules = [];
    const pushRule = (id, axis, token, src) => {
      const entry = { id, axis, token, source: src };
      if (span) entry.span = span;
      rules.push(entry);
    };

    let httpSemantics = 'read';
    if (graphqlType === 'query') httpSemantics = 'graphql_query';
    else if (graphqlType === 'mutation') httpSemantics = 'graphql_mutation';
    else if (m === 'DELETE') httpSemantics = 'delete';
    else if (m === 'PUT' || m === 'PATCH') httpSemantics = 'write';
    else if (m === 'POST') httpSemantics = safety === 'READ_POST' ? 'read_post' : 'write';
    else httpSemantics = safety === 'READ' ? 'read' : 'get_mutating_conflict';

    pushRule(
      ruleId,
      'httpSemantics',
      matchedTokens[0] || m.toLowerCase(),
      matchedTokens[0] ? tokenSourceOf(matchedTokens[0]) : 'method'
    );

    // Axis 2: dataSensitivity (independent of HTTP mutation!)
    let dataSensitivity = 'none';
    if (credentialNouns.length > 0) {
      dataSensitivity = 'credential';
      for (const tok of credentialNouns) {
        pushRule('data_sensitivity_credential', 'dataSensitivity', tok, tokenSourceOf(tok));
      }
    } else if (privilegeNouns.length > 0) {
      dataSensitivity = 'privilege';
      for (const tok of privilegeNouns) {
        pushRule('data_sensitivity_privilege', 'dataSensitivity', tok, tokenSourceOf(tok));
      }
    } else if (financialNouns.length > 0) {
      dataSensitivity = 'financial';
      for (const tok of financialNouns) {
        pushRule('data_sensitivity_financial', 'dataSensitivity', tok, tokenSourceOf(tok));
      }
    } else if (identityNouns.length > 0) {
      dataSensitivity = 'identity';
      for (const tok of identityNouns) {
        pushRule('data_sensitivity_identity', 'dataSensitivity', tok, tokenSourceOf(tok));
      }
    } else if (tokenNouns.length > 0) {
      dataSensitivity = 'token';
      for (const tok of tokenNouns) {
        pushRule('data_sensitivity_token', 'dataSensitivity', tok, tokenSourceOf(tok));
      }
    } else {
      pushRule('data_sensitivity_none', 'dataSensitivity', m.toLowerCase(), 'method');
    }

    // Axis 3: blastRadius (none / medium / high — irreversible, batch, or credential/privilege/financial mutation)
    let blastRadius = 'none';
    const mutating = safety === 'WRITE' || safety === 'DANGEROUS_WRITE';
    if (!mutating) {
      blastRadius = 'none';
      if (verifyVerbs.length > 0) {
        pushRule('blast_radius_none_verify', 'blastRadius', verifyVerbs[0], tokenSourceOf(verifyVerbs[0]));
      } else {
        pushRule('blast_radius_none_read', 'blastRadius', m.toLowerCase(), 'method');
      }
    } else if (
      m === 'DELETE' ||
      dangerousVerbs.length > 0 ||
      batchTokens.length > 0 ||
      dataSensitivity === 'credential' ||
      dataSensitivity === 'privilege' ||
      dataSensitivity === 'financial'
    ) {
      blastRadius = 'high';
      const trigger = dangerousVerbs[0] || batchTokens[0] || credentialNouns[0] || privilegeNouns[0] || financialNouns[0] || m.toLowerCase();
      pushRule(
        m === 'DELETE' || dangerousVerbs.length > 0
          ? 'blast_radius_high_irreversible'
          : batchTokens.length > 0
            ? 'blast_radius_high_batch'
            : `blast_radius_high_${dataSensitivity}_mutation`,
        'blastRadius',
        trigger,
        trigger === m.toLowerCase() ? 'method' : tokenSourceOf(trigger)
      );
    } else {
      blastRadius = 'medium';
      const trigger = writeVerbs[0] || m.toLowerCase();
      pushRule(
        'blast_radius_medium_mutation',
        'blastRadius',
        trigger,
        trigger === m.toLowerCase() ? 'method' : tokenSourceOf(trigger)
      );
    }

    const requiresHuman = mutating || blastRadius === 'high';
    pushRule(
      requiresHuman ? 'requires_human_mutating_or_high_blast' : 'requires_human_false_readonly',
      'requiresHuman',
      matchedTokens[0] || m.toLowerCase(),
      matchedTokens[0] ? tokenSourceOf(matchedTokens[0]) : 'method'
    );
    return {
      httpSemantics,
      dataSensitivity,
      blastRadius,
      requiresHuman,
      rules
    };
  };

  const makeResult = (safety, rule, matchedTokens, summary, { conflict = false, needsReview = false } = {}) => ({
    safety,
    safetyConflict: conflict,
    safetyNeedsReview: needsReview || conflict,
    safetyAxes: buildSafetyAxes(safety, rule, matchedTokens),
    safetyEvidence: {
      rule,
      method: m,
      matchedTokens,
      source,
      staticOnly,
      summary
    }
  });

  if (graphqlType === 'query') {
    return makeResult('READ', 'graphql_query', ['query'], 'GraphQL query operation');
  }
  if (graphqlType === 'mutation') {
    const isDanger = dangerousVerbs.length > 0 || sensitiveNouns.length > 0;
    return makeResult(
      isDanger ? 'DANGEROUS_WRITE' : 'WRITE',
      isDanger ? 'graphql_dangerous_mutation' : 'graphql_mutation',
      isDanger ? unique([...dangerousVerbs, ...sensitiveNouns]) : ['mutation'],
      isDanger ? `GraphQL mutation matched sensitive/destructive token(s)` : 'GraphQL mutation operation'
    );
  }

  // GET / HEAD / OPTIONS: check for mutating verb conflict (e.g. GET /.../callingSetAgentInfo)
  if (m === 'GET' || m === 'HEAD' || m === 'OPTIONS') {
    const isTokenFetchPath =
      tokenNouns.length > 0 &&
      dangerousVerbs.length === 0 &&
      pathWords.length > 0 &&
      TOKEN_NOUNS.has(pathWords[pathWords.length - 1]);

    if (getConflictWriteVerbs.length > 0 && !isTokenFetchPath) {
      // Only suppress a write token when an explicit read verb precedes it in the SAME segment/symbol
      // AND it modifies a read/history noun (e.g. listSendHistory, getUpdateLogs) rather than a separate
      // action path segment (e.g. GET /api/v1/view/users/delete/:id or GET /api/v1/check/revoke/:id).
      const isBenignReadCompound = (tokenList) => {
        const firstReadIdx = tokenList.findIndex((w) => READ_VERBS.has(w));
        const firstWriteIdx = tokenList.findIndex(
          (w, i) => GET_CONFLICT_WRITE_VERBS.has(w) && !isContextualPayQualifier(tokenList, i)
        );
        if (firstReadIdx === -1 || firstWriteIdx === -1 || firstReadIdx >= firstWriteIdx) return false;
        const hasDangerousInSeg = tokenList.some(
          (w, i) => DANGEROUS_VERBS.has(w) && !isContextualPayQualifier(tokenList, i)
        );
        const hasHistoryOrLogNoun = tokenList.some(
          (w, i) => i > firstWriteIdx && /^(history|log|logs|record|records|list|detail|details|count|status|audit|info|summary|report)$/i.test(w)
        );
        if (hasDangerousInSeg && !hasHistoryOrLogNoun) return false;
        return hasHistoryOrLogNoun || !hasDangerousInSeg;
      };

      const pathSegments = String(pathTemplate || '')
        .split('?')[0]
        .split('/')
        .filter((seg) => seg && !seg.startsWith(':'));
      const conflictInPath = pathSegments.some((seg) => {
        const segWords = splitIdentifierWords(seg);
        const hasWrite = segWords.some(
          (w, i) => GET_CONFLICT_WRITE_VERBS.has(w) && !isContextualPayQualifier(segWords, i)
        );
        return hasWrite && !isBenignReadCompound(segWords);
      });
      const conflictInSymbol =
        symbolWords.some((w, i) => GET_CONFLICT_WRITE_VERBS.has(w) && !isContextualPayQualifier(symbolWords, i)) &&
        !isBenignReadCompound(symbolWords);

      if (conflictInPath || conflictInSymbol) {
        const isDanger =
          dangerousVerbs.length > 0 || (getConflictWriteVerbs.length > 0 && (sensitiveNouns.length > 0 || tokenNouns.length > 0));
        const escalated = isDanger ? 'DANGEROUS_WRITE' : 'WRITE';
        const matched = unique([...dangerousVerbs, ...getConflictWriteVerbs, ...sensitiveNouns]);
        return makeResult(
          escalated,
          'http_method_verb_conflict',
          matched,
          `${m} endpoint contains mutating verb(s) [${getConflictWriteVerbs.join(', ')}]; escalated to ${escalated} (fail-closed) pending human review`,
          { conflict: true, needsReview: true }
        );
      }
    }
    return makeResult(
      'READ',
      readVerbs.length > 0 || readNouns.length > 0 ? 'http_get_read_verb' : 'http_get_method',
      unique([...readVerbs, ...readNouns]),
      `${m} endpoint with read semantics`
    );
  }

  if (m === 'DELETE') {
    const hasOnlyReadVerb = readVerbs.length > 0 && dangerousVerbs.length === 0 && writeVerbs.length === 0;
    return makeResult(
      'DANGEROUS_WRITE',
      hasOnlyReadVerb ? 'http_delete_read_conflict' : 'http_delete_method',
      hasOnlyReadVerb ? readVerbs : unique(['delete', ...dangerousVerbs]),
      hasOnlyReadVerb
        ? `DELETE endpoint matched read verb(s) [${readVerbs.join(', ')}]; kept DANGEROUS_WRITE (fail-closed)`
        : 'HTTP DELETE treated as DANGEROUS_WRITE',
      { conflict: hasOnlyReadVerb, needsReview: hasOnlyReadVerb }
    );
  }

  if (m === 'PUT' || m === 'PATCH') {
    const isDanger = dangerousVerbs.length > 0 || sensitiveNouns.length > 0 || tokenNouns.length > 0;
    const hasOnlyReadVerb = readVerbs.length > 0 && writeVerbs.length === 0 && dangerousVerbs.length === 0;
    return makeResult(
      isDanger ? 'DANGEROUS_WRITE' : 'WRITE',
      hasOnlyReadVerb
        ? 'http_write_read_conflict'
        : isDanger
          ? 'http_write_sensitive_resource'
          : 'http_write_method',
      isDanger ? unique([...dangerousVerbs, ...sensitiveNouns, ...tokenNouns]) : writeVerbs.length ? writeVerbs : [m.toLowerCase()],
      hasOnlyReadVerb
        ? `${m} endpoint matched read verb(s) [${readVerbs.join(', ')}]; kept ${isDanger ? 'DANGEROUS_WRITE' : 'WRITE'} (fail-closed)`
        : isDanger
          ? `${m} targets destructive or sensitive resource`
          : `HTTP ${m} mutating operation`,
      { conflict: hasOnlyReadVerb, needsReview: hasOnlyReadVerb }
    );
  }

  // POST: verify/check-only endpoints (e.g. verify_pay_pwd) have zero blast radius even on sensitive nouns -> READ_POST!
  if (verifyVerbs.length > 0 && dangerousVerbs.length === 0 && writeVerbs.length === 0) {
    return makeResult(
      'READ_POST',
      'post_verify_read_semantics',
      unique([...verifyVerbs, ...credentialNouns, ...financialNouns]),
      `POST verification endpoint [${verifyVerbs.join(', ')}] does not mutate state; classified as READ_POST`
    );
  }

  // POST: verb-first classification (sensitive nouns alone do NOT override read/token-fetch endpoints!)
  if (dangerousVerbs.length > 0) {
    return makeResult(
      'DANGEROUS_WRITE',
      'post_dangerous_verb',
      unique([...dangerousVerbs, ...sensitiveNouns, ...tokenNouns]),
      `POST matched destructive verb(s) [${dangerousVerbs.join(', ')}]`
    );
  }
  if (writeVerbs.length > 0 && (sensitiveNouns.length > 0 || tokenNouns.length > 0)) {
    const matched = unique([...writeVerbs, ...sensitiveNouns, ...tokenNouns]);
    return makeResult(
      'DANGEROUS_WRITE',
      'post_mutating_sensitive_resource',
      matched,
      `POST mutating verb(s) [${writeVerbs.join(', ')}] combined with sensitive resource [${unique([...sensitiveNouns, ...tokenNouns]).join(', ')}]`
    );
  }
  if (writeVerbs.length > 0) {
    return makeResult(
      'WRITE',
      'post_write_verb',
      writeVerbs,
      `POST matched write verb(s) [${writeVerbs.join(', ')}]`
    );
  }
  if (readVerbs.length > 0 || readNouns.length > 0) {
    const matched = unique([...readVerbs, ...readNouns]);
    return makeResult(
      'READ_POST',
      'post_read_semantics',
      matched,
      `POST matched read token(s) [${matched.join(', ')}]`
    );
  }
  if (tokenNouns.length > 0) {
    return makeResult(
      'READ_POST',
      'post_token_acquisition',
      tokenNouns,
      `POST token acquisition endpoint [${tokenNouns.join(', ')}] without destructive verb; classified as READ_POST (advisory in cold scan)`
    );
  }

  // Fail-closed default for unknown POST endpoints (e.g. POST /api/v1/common/pwd -> WRITE + dataSensitivity:credential + blastRadius:high + requiresHuman:true)
  return makeResult(
    'WRITE',
    credentialNouns.length > 0 ? 'post_credential_mutation' : 'unknown_post_default_write',
    credentialNouns.length > 0 ? credentialNouns : [],
    credentialNouns.length > 0
      ? `POST targets credential resource [${credentialNouns.join(', ')}] without read/verify verb; requires human confirmation`
      : 'Unknown POST semantics; defaulting to WRITE (fail-closed) pending confirmation',
    { needsReview: true }
  );
}

export function classifySafety(input) {
  return classifySafetyDetailed(input).safety;
}

export function isMutatingSafety(safety) {
  return safety === 'WRITE' || safety === 'DANGEROUS_WRITE';
}
