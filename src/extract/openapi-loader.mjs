import fs from 'node:fs/promises';
import path from 'node:path';
import { normalizeMethod } from '../ir/schema.mjs';

function schemaToParamMap(schema, requiredList = []) {
  const out = {};
  if (!schema || typeof schema !== 'object') return out;
  const reqSet = new Set(Array.isArray(requiredList) ? requiredList : schema.required || []);
  const props = schema.properties || {};
  for (const [k, v] of Object.entries(props)) {
    if (!v || typeof v !== 'object') continue;
    out[k] = {
      type: v.type || 'string',
      required: reqSet.has(k),
      description: v.description || v.summary || '',
      enum: Array.isArray(v.enum) ? v.enum : undefined,
      example: v.example
    };
  }
  return out;
}

/**
 * Parse an OpenAPI 3.x or Swagger 2.0 JSON object into canonical WebGraft capability candidates.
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
  const defaultPrefix = baseUrls[0] && baseUrls[0].startsWith('/') ? baseUrls[0] : '';

  for (const [rawPath, pathItem] of Object.entries(spec.paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    // Convert OpenAPI {id} -> :id
    const pathTemplate = rawPath.replace(/\{([a-zA-Z_][a-zA-Z0-9_]*)\}/g, ':$1');

    for (const [rawMethod, op] of Object.entries(pathItem)) {
      const method = normalizeMethod(rawMethod);
      if (!method || !op || typeof op !== 'object') continue;

      const queryParams = {};
      const pathParams = {};
      let bodyParams = {};

      const allParams = [...(pathItem.parameters || []), ...(op.parameters || [])];
      for (const p of allParams) {
        if (!p || !p.name) continue;
        const meta = {
          type: p.schema?.type || p.type || 'string',
          required: Boolean(p.required),
          description: p.description || '',
          enum: p.schema?.enum || p.enum,
          example: p.example ?? p.schema?.example
        };
        if (p.in === 'query') queryParams[p.name] = meta;
        else if (p.in === 'path') pathParams[p.name] = { ...meta, required: true };
        else if (p.in === 'body' && p.schema) bodyParams = { ...bodyParams, ...schemaToParamMap(p.schema) };
      }

      const jsonBodySchema = op.requestBody?.content?.['application/json']?.schema;
      if (jsonBodySchema) {
        bodyParams = { ...bodyParams, ...schemaToParamMap(jsonBodySchema) };
      }

      capabilities.push({
        method,
        methodExplicit: true,
        url: pathTemplate,
        baseUrl: defaultPrefix && !pathTemplate.startsWith(defaultPrefix) ? defaultPrefix : '',
        symbolName: op.operationId || '',
        description: op.summary || op.description || '',
        pathParams,
        queryParams,
        bodyParams,
        evidence: ['openapi'],
        extractionKind: 'openapi',
        schemaSources: ['openapi'],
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
