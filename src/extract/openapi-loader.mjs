import fs from 'node:fs/promises';
import path from 'node:path';
import { normalizeMethod } from '../ir/schema.mjs';

function resolveLocalRef(rootSpec, refStr) {
  if (!rootSpec || typeof refStr !== 'string' || !refStr.startsWith('#/')) return null;
  const parts = refStr
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = rootSpec;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || !(part in cur)) return null;
    cur = cur[part];
  }
  return cur && typeof cur === 'object' ? cur : null;
}

function resolveSchemaObject(schema, rootSpec = null, visitedRefs = new Set()) {
  if (!schema || typeof schema !== 'object') {
    return { properties: {}, required: [], unresolvedRef: false };
  }
  if (typeof schema.$ref === 'string') {
    if (visitedRefs.has(schema.$ref)) {
      return { properties: {}, required: [], unresolvedRef: false };
    }
    const target = resolveLocalRef(rootSpec, schema.$ref);
    if (!target) {
      return { properties: {}, required: [], unresolvedRef: true };
    }
    const nextVisited = new Set(visitedRefs);
    nextVisited.add(schema.$ref);
    return resolveSchemaObject(target, rootSpec, nextVisited);
  }

  let properties = { ...(schema.properties || {}) };
  const requiredSet = new Set(Array.isArray(schema.required) ? schema.required : []);
  let unresolvedRef = false;

  if (Array.isArray(schema.allOf)) {
    for (const branch of schema.allOf) {
      const sub = resolveSchemaObject(branch, rootSpec, visitedRefs);
      if (sub.unresolvedRef) unresolvedRef = true;
      properties = { ...properties, ...sub.properties };
      for (const r of sub.required) requiredSet.add(r);
    }
  }

  return {
    type: schema.type,
    format: schema.format,
    enum: schema.enum,
    description: schema.description || schema.summary,
    example: schema.example,
    properties,
    required: [...requiredSet],
    unresolvedRef
  };
}

function schemaToParamMap(schema, requiredList = null, rootSpec = null) {
  const out = {};
  if (!schema || typeof schema !== 'object') return { params: out, unresolvedRef: false };
  const resolved = resolveSchemaObject(schema, rootSpec);
  const reqSet = new Set(Array.isArray(requiredList) ? requiredList : resolved.required || []);
  const props = resolved.properties || {};
  for (const [k, rawV] of Object.entries(props)) {
    if (!rawV || typeof rawV !== 'object') continue;
    const v = typeof rawV.$ref === 'string' ? resolveSchemaObject(rawV, rootSpec) : rawV;
    const isBinary = v.format === 'binary' || v.format === 'byte';
    out[k] = {
      type: isBinary ? 'file' : v.type || 'string',
      required: reqSet.has(k),
      description: v.description || v.summary || '',
      enum: Array.isArray(v.enum) ? v.enum : undefined,
      example: v.example
    };
  }
  return { params: out, unresolvedRef: resolved.unresolvedRef };
}

function parseServerPrefix(serverUrl = '') {
  const raw = String(serverUrl || '').trim();
  if (!raw) return { origin: '', prefix: '' };
  if (/^https?:\/\//i.test(raw)) {
    try {
      const parsed = new URL(raw);
      const pathname = parsed.pathname.replace(/\/+$/, '');
      return {
        origin: parsed.origin,
        prefix: pathname && pathname !== '/' ? pathname : ''
      };
    } catch {
      return { origin: '', prefix: '' };
    }
  }
  if (raw.startsWith('/')) {
    const clean = raw.replace(/\/+$/, '');
    return { origin: '', prefix: clean === '/' ? '' : clean };
  }
  return { origin: '', prefix: '' };
}

/**
 * Parse an OpenAPI 3.x or Swagger 2.0 JSON object into canonical WebGraft capability candidates.
 * Resolves local `$ref` pointers, `allOf` composition, `schema.required`, JSON/multipart/urlencoded
 * request bodies, and full-URL `servers[0].url` base prefixes cleanly.
 */
export function extractFromOpenApiSpec(spec, sourceFile = 'openapi.json') {
  if (!spec || typeof spec !== 'object' || !spec.paths || typeof spec.paths !== 'object') {
    return { capabilities: [], baseUrls: [] };
  }

  const baseUrls = [];
  if (Array.isArray(spec.servers)) {
    for (const s of spec.servers) {
      if (s?.url) baseUrls.push(s.url);
    }
  } else if (spec.basePath) {
    baseUrls.push(spec.basePath);
  }

  const capabilities = [];
  const serverInfo = parseServerPrefix(baseUrls[0] || '');
  const defaultPrefix = serverInfo.prefix;
  const serverOrigin = serverInfo.origin;

  for (const [rawPath, pathItem] of Object.entries(spec.paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    // Convert OpenAPI {id} or {user-id} -> :id / :user_id
    const pathTemplate = rawPath.replace(/\{([a-zA-Z_][a-zA-Z0-9_-]*)\}/g, (_, n) => `:${n.replace(/-/g, '_')}`);

    for (const [rawMethod, op] of Object.entries(pathItem)) {
      const method = normalizeMethod(rawMethod);
      if (!method || !op || typeof op !== 'object') continue;

      const queryParams = {};
      const pathParams = {};
      let bodyParams = {};
      let contentType = '';
      let hasRequestBodyDecl = Boolean(op.requestBody);
      let bodySchemaUnresolved = false;

      const allParams = [...(pathItem.parameters || []), ...(op.parameters || [])];
      for (const rawParam of allParams) {
        const p = typeof rawParam?.$ref === 'string' ? resolveLocalRef(spec, rawParam.$ref) : rawParam;
        if (!p || !p.name) continue;
        const pSchema = typeof p.schema?.$ref === 'string' ? resolveSchemaObject(p.schema, spec) : p.schema;
        const meta = {
          type: pSchema?.type || p.type || 'string',
          required: Boolean(p.required),
          description: p.description || '',
          enum: pSchema?.enum || p.enum,
          example: p.example ?? pSchema?.example
        };
        if (p.in === 'query') queryParams[p.name] = meta;
        else if (p.in === 'path') pathParams[p.name] = { ...meta, required: true };
        else if (p.in === 'body' && p.schema) {
          hasRequestBodyDecl = true;
          const res = schemaToParamMap(p.schema, null, spec);
          bodyParams = { ...bodyParams, ...res.params };
          if (res.unresolvedRef) bodySchemaUnresolved = true;
        }
      }

      const rawReqBody =
        typeof op.requestBody?.$ref === 'string' ? resolveLocalRef(spec, op.requestBody.$ref) : op.requestBody;
      const content = rawReqBody?.content || {};
      const bodyMediaTypes = [
        'application/json',
        'multipart/form-data',
        'application/x-www-form-urlencoded'
      ];
      const matchedMedia =
        bodyMediaTypes.find((mt) => content[mt]?.schema) ||
        Object.keys(content).find((mt) => content[mt]?.schema) ||
        '';
      if (matchedMedia) {
        contentType = matchedMedia;
        const res = schemaToParamMap(content[matchedMedia].schema, null, spec);
        bodyParams = { ...bodyParams, ...res.params };
        if (res.unresolvedRef) bodySchemaUnresolved = true;
      }

      const hasUnresolvedEmptyBody = hasRequestBodyDecl && bodySchemaUnresolved && Object.keys(bodyParams).length === 0;
      const schemaSources = hasUnresolvedEmptyBody ? [] : ['openapi'];

      capabilities.push({
        method,
        methodExplicit: true,
        url: pathTemplate,
        origin: serverOrigin || undefined,
        baseUrl: defaultPrefix && !pathTemplate.startsWith(defaultPrefix) ? defaultPrefix : '',
        contentType: contentType || undefined,
        symbolName: op.operationId || '',
        description: op.summary || op.description || '',
        pathParams,
        queryParams,
        bodyParams,
        evidence: ['openapi'],
        extractionKind: 'openapi',
        schemaSources,
        sourceFile
      });
    }
  }

  return { capabilities, baseUrls };
}

export async function loadOpenApiSource(fileOrUrl) {
  if (/^https?:\/\//i.test(fileOrUrl)) {
    const res = await fetch(fileOrUrl);
    if (!res.ok) throw new Error(`Failed to fetch OpenAPI spec (${res.status}): ${fileOrUrl}`);
    const spec = await res.json();
    return extractFromOpenApiSpec(spec, fileOrUrl);
  }
  const abs = path.resolve(fileOrUrl);
  const spec = JSON.parse(await fs.readFile(abs, 'utf8'));
  return extractFromOpenApiSpec(spec, path.basename(abs));
}

export async function findOpenApiInRepo(repoDir) {
  const candidates = ['openapi.json', 'swagger.json', 'docs/openapi.json', 'api/openapi.json', 'public/openapi.json'];
  for (const rel of candidates) {
    const abs = path.join(repoDir, rel);
    try {
      const raw = await fs.readFile(abs, 'utf8');
      const parsed = JSON.parse(raw);
      if (parsed && (parsed.openapi || parsed.swagger) && parsed.paths) {
        return extractFromOpenApiSpec(parsed, rel);
      }
    } catch {
      // not found or invalid
    }
  }
  return { capabilities: [], baseUrls: [] };
}
