import { decodeJwt, createRemoteJWKSet, jwtVerify } from 'jose';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema, type CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { HANDLERS, ServerMode, getToolsForScopes } from '@auth0/auth0-mcp-server';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import { DynamoDBClient, GetItemCommand } from '@aws-sdk/client-dynamodb';

// The OCI Vault reader/writer comes from the dvly-oci-secrets Lambda layer and
// is intentionally not bundled (see externalModules in apiStack.ts). This ESM
// bundle gets a real `require` from the esbuild banner.
interface OciSecretsModule {
  configure(overrides: { privateKeyPem?: string }): void;
  getSecretByName(name: string): Promise<string>;
  createOrUpdateSecret(args: {
    name: string;
    value: string;
    description?: string;
    metadata?: Record<string, string>;
  }): Promise<unknown>;
}
// eslint-disable-next-line @typescript-eslint/no-var-requires
const ociSecrets = require('dvly-oci-secrets') as OciSecretsModule;

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamoClient = new DynamoDBClient({ region });
const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';
// Assignment table: userId (Auth0 sub) -> tenantId. Authoritative source of who
// may operate on a given tenant (see configure-tenant / provision-tenant).
const TENANT_MAP_TABLE = process.env.TENANT_MAP_TABLE ?? 'dvly-user-tenant-map';
const OCI_KEY_SSM_NAME = process.env.OCI_KEY_SSM_NAME!;

// Trusted proxies (e.g. the chatbot backend) may call the MCP server on behalf of
// an authenticated end-user, passing that user's Auth0 sub via X-Auth0-Sub. Only
// honored when the *verified token* belongs to a configured trusted proxy sub —
// an ordinary caller's header is ignored and they are attributed from their own
// token. Mirrors provision-tenant/index.ts.
const TRUSTED_PROXY_SUBS = (process.env.TRUSTED_PROXY_SUBS ?? '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// OCI secret name for a tenant's management_client credentials (see provision-tenant).
const tenantSecretName = (tenantId: string) => `auth0.tenants.${tenantId}`;

// OCI secret name for an Auth0 application's client credentials. OCI allows only
// [A-Za-z0-9._-] in secret names, so dots are used as separators.
const appCredentialSecretName = (tenantId: string, clientId: string) =>
  `auth0.apps.${tenantId}.${clientId}`;

// OCI freeform tag values reject characters that can appear in Auth0 subs/app names.
const ociTagValue = (value: string) => value.replace(/[^\w\s.:/=+\-@.]/g, '-');

// Fetch the OCI signing key from SSM once per container and configure the layer.
let _ociReady: Promise<void> | null = null;
function initOci(): Promise<void> {
  if (!_ociReady) {
    _ociReady = (async () => {
      const ssm = new SSMClient({ region });
      const resp = await ssm.send(new GetParameterCommand({
        Name: OCI_KEY_SSM_NAME,
        WithDecryption: true,
      }));
      const privateKeyPem = Buffer.from(resp.Parameter?.Value ?? '', 'base64').toString('utf8');
      ociSecrets.configure({ privateKeyPem });
    })();
  }
  return _ociReady;
}

// Issuers trusted for the first-party (our own chatbot) path — same list the
// shared authorizer uses. Any other verified issuer is treated as third-party
// (a tenant's own Auth0 domain, reached via CIMD + enterprise federation).
const TRUSTED_ISSUERS = (process.env.TRUSTED_ISSUERS ?? '').split(',').filter(Boolean);
// Base URL of this API (e.g. https://xxxx.execute-api.us-east-1.amazonaws.com),
// used to build the canonical MCP resource URI and protected-resource metadata URL.
const API_BASE_URL = process.env.API_BASE_URL ?? '';

// Mirrors ELEVATED_SCOPES in provision-tenant/index.ts — every tenant's management
// client is granted exactly this scope set, so tool availability is the same for all.
const ELEVATED_SCOPES = [
  'read:client_grants', 'create:client_grants', 'update:client_grants',
  'read:clients', 'create:clients', 'update:clients', 'delete:clients',
  'read:client_keys', 'create:client_keys', 'update:client_keys',
  'read:connections', 'create:connections', 'update:connections', 'delete:connections',
  'read:connections_options', 'update:connections_options',
  'read:resource_servers', 'create:resource_servers', 'update:resource_servers',
  'read:actions', 'create:actions', 'update:actions', 'delete:actions',
  'read:triggers', 'update:triggers',
  'read:rules', 'create:rules', 'update:rules', 'delete:rules',
  'read:hooks', 'create:hooks', 'update:hooks',
  'read:logs', 'read:users',
  'read:tenant_settings', 'update:tenant_settings',
  'read:prompts', 'update:prompts',
  'read:branding', 'update:branding',
  'read:email_templates', 'update:email_templates',
  'read:email_provider', 'update:email_provider',
  'read:organizations', 'create:organizations', 'update:organizations',
  'read:log_streams', 'create:log_streams', 'update:log_streams', 'delete:log_streams',
  'read:portals', 'create:portals', 'update:portals', 'delete:portals',
  'read:forms', 'create:forms', 'update:forms',
];

// Tools that write to local disk / are meaningless outside a local CLI context.
const LOCAL_ONLY_DENYLIST = new Set(['auth0_save_credentials_to_file']);

type McpTool = ReturnType<typeof getToolsForScopes>[number];

const BUILTIN_TOOLS = getToolsForScopes(ELEVATED_SCOPES).filter(
  (tool) => !tool._meta?.localOnly && !LOCAL_ONLY_DENYLIST.has(tool.name),
);

// Credentials are stored in OCI Vault instead of the MCP caller's filesystem.
// The hosted server runs in Lambda, so the upstream local-file tool cannot work.
const CUSTOM_TOOLS: McpTool[] = [
  {
    name: 'dvly_store_app_credentials',
    description:
      'Fetch an Auth0 application client secret from the Management API and store it in OCI Vault ' +
      'for this tenant. Use this after creating an application outside MCP, or to retry storage ' +
      'if automatic storage failed. Returns only the secret name, never the secret itself.',
    inputSchema: {
      type: 'object',
      properties: {
        client_id: {
          type: 'string',
          description: 'Client ID of the Auth0 application whose credentials should be stored',
        },
      },
      required: ['client_id'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Store App Credentials in OCI',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'dvly_get_app_credentials',
    description:
      'Retrieve an Auth0 application client secret from OCI Vault so the coding agent can ' +
      'configure the application to obtain tokens. The secret is returned in the tool result; ' +
      'never echo it into chat, logs, source control, or generated documentation. Set ' +
      'include_secret=false to verify storage without exposing the secret.',
    inputSchema: {
      type: 'object',
      properties: {
        client_id: {
          type: 'string',
          description: 'Client ID of the Auth0 application whose credentials should be retrieved',
        },
        include_secret: {
          type: 'boolean',
          description: 'Return the client secret. Defaults to true. Set false to inspect metadata only.',
        },
      },
      required: ['client_id'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Get App Credentials from OCI',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

const AVAILABLE_TOOLS = [...BUILTIN_TOOLS, ...CUSTOM_TOOLS];

interface ManagementClientSecret {
  client_id: string;
  client_secret: string;
  domain: string;
  tenant_name: string;
}

interface TenantRecord {
  created_by_sub?: string;
  domain?: string;
}

async function getTenantRecord(tenantId: string): Promise<TenantRecord | null> {
  const res = await dynamoClient.send(new GetItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
  }));
  if (!res.Item) return null;
  return {
    created_by_sub: res.Item['created_by_sub']?.S,
    domain: res.Item['domain']?.S,
  };
}

// A user authenticated into the tenant through our shared ciam enterprise
// connection gets a tenant-local `sub` of the form
//   oidc|<connection>|<ciam_sub>   e.g. oidc|dvly-solutions|auth0|6aa0...
// We authorize against the *upstream* ciam identity (auth0|6aa0...), which is
// what the assignment table stores. Anything without that prefix is treated as
// its own identity (e.g. a native tenant user), which the table then decides on.
function upstreamSub(sub: string | undefined): string | undefined {
  if (!sub) return undefined;
  const m = sub.match(/^oidc\|[^|]+\|(.+)$/);
  return m ? m[1] : sub;
}

async function isUserAssignedToTenant(userId: string, tenantId: string): Promise<boolean> {
  const res = await dynamoClient.send(new GetItemCommand({
    TableName: TENANT_MAP_TABLE,
    Key: { userId: { S: userId }, tenantId: { S: tenantId } },
  }));
  return !!res.Item;
}

async function getManagementClientSecret(tenantId: string): Promise<ManagementClientSecret> {
  await initOci();
  const value = await ociSecrets.getSecretByName(tenantSecretName(tenantId));
  return JSON.parse(value) as ManagementClientSecret;
}

// Cached per warm Lambda instance, keyed by tenant — avoids a token exchange on every call.
const tokenCache = new Map<string, { token: string; expiresAt: number }>();

async function getManagementToken(tenantId: string, mc: ManagementClientSecret): Promise<string> {
  const cached = tokenCache.get(tenantId);
  if (cached && cached.expiresAt > Date.now() + 30_000) return cached.token;

  const res = await fetch(`https://${mc.domain}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id: mc.client_id,
      client_secret: mc.client_secret,
      audience: `https://${mc.domain}/api/v2/`,
      grant_type: 'client_credentials',
    }),
  });
  if (!res.ok) {
    throw new Error(`Token exchange failed ${res.status}: ${await res.text()}`);
  }
  const { access_token, expires_in } = await res.json() as { access_token: string; expires_in: number };
  tokenCache.set(tenantId, { token: access_token, expiresAt: Date.now() + expires_in * 1000 });
  return access_token;
}


interface ToolResultContent {
  type: string;
  text?: string;
  [key: string]: unknown;
}

interface ToolResult {
  content: ToolResultContent[];
  isError: boolean;
}

interface ToolContext {
  tenantId: string;
  domain: string;
  managementToken: string;
  effectiveSub?: string;
}

interface Auth0ClientDetails {
  client_id?: string;
  client_secret?: string;
  name?: string;
  app_type?: string;
  token_endpoint_auth_method?: string;
  client_authentication_methods?: unknown;
  [key: string]: unknown;
}

type CredentialStorageResult =
  | {
      status: 'stored';
      provider: 'oci-vault';
      secret_name: string;
      retrieval_tool: 'dvly_get_app_credentials';
      token_endpoint: string;
    }
  | { status: 'skipped'; reason: string }
  | { status: 'error'; error: string; retry_tool: 'dvly_store_app_credentials' };

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function jsonToolResult(value: unknown, isError = false): ToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    isError,
  };
}

function parseToolResultJson(result: ToolResult): Record<string, unknown> | undefined {
  const text = result.content.find((item) => item.type === 'text' && typeof item.text === 'string')?.text;
  if (!text) return undefined;
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : undefined;
  } catch {
    return undefined;
  }
}

function replaceToolResultJson(result: ToolResult, value: Record<string, unknown>): ToolResult {
  return {
    ...result,
    content: [{ type: 'text', text: JSON.stringify(value, null, 2) }],
  };
}

async function fetchAuth0Client(
  domain: string,
  managementToken: string,
  clientId: string,
): Promise<Auth0ClientDetails> {
  const url = `https://${domain}/api/v2/clients/${encodeURIComponent(clientId)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${managementToken}` },
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`Auth0 client lookup failed (${res.status}): ${text.slice(0, 300)}`);
  }
  return JSON.parse(text) as Auth0ClientDetails;
}

async function storeAppCredentials(
  ctx: ToolContext,
  clientId: string,
): Promise<CredentialStorageResult> {
  const app = await fetchAuth0Client(ctx.domain, ctx.managementToken, clientId);
  if (!app.client_secret) {
    return {
      status: 'skipped',
      reason:
        'Auth0 returned no client secret. Public clients and private_key_jwt applications ' +
        'do not have a client secret; no credential was stored.',
    };
  }

  const secretName = appCredentialSecretName(ctx.tenantId, clientId);
  const tokenEndpoint = `https://${ctx.domain}/oauth/token`;
  const appName = typeof app.name === 'string' ? app.name : clientId;

  await initOci();
  await ociSecrets.createOrUpdateSecret({
    name: secretName,
    description: `Auth0 application credentials for ${appName.slice(0, 120)} in tenant ${ctx.tenantId}`.slice(0, 400),
    value: JSON.stringify({
      client_id: clientId,
      client_secret: app.client_secret,
      domain: ctx.domain,
      token_endpoint: tokenEndpoint,
      auth0_tenant_id: ctx.tenantId,
      app_name: appName,
      app_type: app.app_type,
      token_endpoint_auth_method: app.token_endpoint_auth_method,
      client_authentication_methods: app.client_authentication_methods,
      created_at: new Date().toISOString(),
      created_by_sub: ctx.effectiveSub,
    }),
    metadata: {
      'auth0-tenant-id': ociTagValue(ctx.tenantId),
      'auth0-client-id': ociTagValue(clientId),
      'source': 'auth0-tenant-mcp',
    },
  });

  console.log('[mcp] stored app credentials in OCI', JSON.stringify({
    tenantId: ctx.tenantId,
    clientId,
    secretName,
    createdBy: ctx.effectiveSub,
  }));

  return {
    status: 'stored',
    provider: 'oci-vault',
    secret_name: secretName,
    retrieval_tool: 'dvly_get_app_credentials',
    token_endpoint: tokenEndpoint,
  };
}

async function handleStoreAppCredentials(
  ctx: ToolContext,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const clientId = typeof args.client_id === 'string' ? args.client_id.trim() : '';
  if (!clientId) return jsonToolResult({ error: 'client_id is required' }, true);

  try {
    return jsonToolResult(await storeAppCredentials(ctx, clientId));
  } catch (err) {
    return jsonToolResult({
      error: `Failed to store credentials: ${errorText(err)}`,
      retry_tool: 'dvly_store_app_credentials',
    }, true);
  }
}

async function handleGetAppCredentials(
  ctx: ToolContext,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  const clientId = typeof args.client_id === 'string' ? args.client_id.trim() : '';
  if (!clientId) return jsonToolResult({ error: 'client_id is required' }, true);

  const includeSecret = args.include_secret !== false;
  const secretName = appCredentialSecretName(ctx.tenantId, clientId);

  try {
    await initOci();
    const raw = await ociSecrets.getSecretByName(secretName);
    const stored = JSON.parse(raw) as Record<string, unknown>;

    if (stored.auth0_tenant_id && stored.auth0_tenant_id !== ctx.tenantId) {
      return jsonToolResult({
        error: 'Stored credentials do not belong to this tenant',
        secret_name: secretName,
      }, true);
    }
    if (stored.client_id !== clientId) {
      return jsonToolResult({
        error: 'Stored credentials do not match the requested client_id',
        secret_name: secretName,
      }, true);
    }

    console.log('[mcp] retrieved app credentials from OCI', JSON.stringify({
      tenantId: ctx.tenantId,
      clientId,
      secretName,
      requestedBy: ctx.effectiveSub,
      includeSecret,
    }));

    const credentials: Record<string, unknown> = {
      client_id: stored.client_id,
      domain: stored.domain,
      token_endpoint: stored.token_endpoint,
      app_name: stored.app_name,
      app_type: stored.app_type,
      token_endpoint_auth_method: stored.token_endpoint_auth_method,
      source: 'oci-vault',
      secret_name: secretName,
      has_client_secret: typeof stored.client_secret === 'string' && stored.client_secret.length > 0,
    };
    if (includeSecret) credentials.client_secret = stored.client_secret;
    return jsonToolResult(credentials);
  } catch (err) {
    return jsonToolResult({
      error: `No stored credentials found for client ${clientId} in this tenant`,
      secret_name: secretName,
      hint: 'Create the application through this MCP server, or call dvly_store_app_credentials.',
      detail: errorText(err),
    }, true);
  }
}

async function handleCreateApplication(
  ctx: ToolContext,
  request: { token: string; parameters: Record<string, unknown> },
  config: { domain: string | undefined; mode?: ServerMode },
): Promise<ToolResult> {
  const handler = HANDLERS['auth0_create_application'];
  if (!handler) {
    return jsonToolResult({ error: 'auth0_create_application is not available' }, true);
  }

  const result = await handler(request, config) as ToolResult;
  if (result.isError) return result;

  const payload = parseToolResultJson(result);
  const clientId = typeof payload?.client_id === 'string' ? payload.client_id : undefined;
  if (!payload || !clientId) return result;

  let storage: CredentialStorageResult;
  try {
    storage = await storeAppCredentials(ctx, clientId);
  } catch (err) {
    console.error('[mcp] failed to store app credentials in OCI', JSON.stringify({
      tenantId: ctx.tenantId,
      clientId,
      error: errorText(err),
    }));
    storage = {
      status: 'error',
      error: errorText(err),
      retry_tool: 'dvly_store_app_credentials',
    };
  }

  return replaceToolResultJson(result, {
    ...payload,
    credentials_storage: storage,
  });
}

function buildServer(ctx: ToolContext): Server {
  const server = new Server(
    { name: 'auth0-tenant-mcp', version: '1.0.0' },
    { capabilities: { tools: {} } },
  );

  const config = { domain: ctx.domain, mode: ServerMode.StreamableHttp };

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const sanitized = AVAILABLE_TOOLS.map(({ _meta, ...rest }) => rest);
    return { tools: sanitized };
  });

  // auth0-mcp-server's HandlerResponse ({content, isError}) is a valid MCP
  // CallToolResult; the installed SDK (1.32.x) resolved newer than the version
  // auth0-mcp-server (pinned to ^1.29.0) was built against, which added a
  // stricter result union (agentic-tasks support) — cast through unknown.
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const toolName = request.params.name;
    const tool = AVAILABLE_TOOLS.find((t) => t.name === toolName);
    if (!tool) {
      throw new Error(`Unknown or restricted tool: ${toolName}`);
    }

    const args = request.params.arguments ?? {};
    let result: ToolResult;

    if (toolName === 'dvly_store_app_credentials') {
      result = await handleStoreAppCredentials(ctx, args);
    } else if (toolName === 'dvly_get_app_credentials') {
      result = await handleGetAppCredentials(ctx, args);
    } else if (toolName === 'auth0_create_application') {
      result = await handleCreateApplication(
        ctx,
        { token: ctx.managementToken, parameters: args },
        config,
      );
    } else {
      const handler = HANDLERS[toolName];
      if (!handler) {
        throw new Error(`Unknown or restricted tool: ${toolName}`);
      }
      result = await handler(
        { token: ctx.managementToken, parameters: args },
        config,
      ) as ToolResult;
    }

    return result as unknown as CallToolResult;
  });

  return server;
}

interface ApiGatewayV2Event {
  rawPath?: string;
  pathParameters?: Record<string, string>;
  headers?: Record<string, string>;
  body?: string;
  isBase64Encoded?: boolean;
  requestContext?: { domainName?: string; http?: { method?: string } };
}

function extractBearerToken(headers: Record<string, string>): string | undefined {
  const auth = headers['authorization'] ?? headers['Authorization'] ?? '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  return match?.[1];
}

function wwwAuthenticateHeader(baseUrl: string, tenantId: string, error?: string): string {
  const parts = ['Bearer'];
  if (error) parts.push(`error="${error}"`);
  parts.push(`resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/mcp/${tenantId}"`);
  return parts.join(' ');
}

// JWKS sets are cached per issuer across warm Lambda invocations.
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function getJwks(issuer: string) {
  if (!jwksCache.has(issuer)) {
    jwksCache.set(issuer, createRemoteJWKSet(new URL('.well-known/jwks.json', issuer)));
  }
  return jwksCache.get(issuer)!;
}

export const handler = async (event: ApiGatewayV2Event) => {
  const tenantId = event.pathParameters?.['tenantId'];
  if (!tenantId) {
    return { statusCode: 400, body: JSON.stringify({ error: 'Missing tenantId path parameter' }) };
  }
  const baseUrl = API_BASE_URL;

  // Protected Resource Metadata (RFC 9728) — unauthenticated, served regardless
  // of the caller's token so OAuth/CIMD clients can discover the authorization
  // server before they have any credential.
  if (event.rawPath?.startsWith('/.well-known/oauth-protected-resource/')) {
    const tenant = await getTenantRecord(tenantId);
    if (!tenant?.domain) {
      return { statusCode: 404, body: JSON.stringify({ error: 'Tenant not found' }) };
    }
    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        resource: `${baseUrl}/mcp/${tenantId}`,
        authorization_servers: [`https://${tenant.domain}/`],
      }),
    };
  }

  const headers = event.headers ?? {};
  const bearerToken = extractBearerToken(headers);
  if (!bearerToken) {
    return {
      statusCode: 401,
      headers: { 'WWW-Authenticate': wwwAuthenticateHeader(baseUrl, tenantId) },
      body: JSON.stringify({ error: 'Missing Authorization header' }),
    };
  }

  let claims: { sub?: string; iss?: string; aud?: string | string[]; [key: string]: unknown };
  try {
    claims = decodeJwt(bearerToken);
  } catch {
    return {
      statusCode: 401,
      headers: { 'WWW-Authenticate': wwwAuthenticateHeader(baseUrl, tenantId, 'invalid_token') },
      body: JSON.stringify({ error: 'Invalid JWT' }),
    };
  }

  const tenant = await getTenantRecord(tenantId);
  if (!tenant) {
    return { statusCode: 404, body: JSON.stringify({ error: 'Tenant not found' }) };
  }

  // No API Gateway authorizer sits in front of this route, so the JWT is
  // verified here. First-party tokens (our chatbot) are checked against the
  // shared trusted-issuer list; anything else is treated as third-party and
  // verified against the target tenant's own Auth0 domain.
  const isFirstParty = !!claims.iss && TRUSTED_ISSUERS.includes(claims.iss);
  let effectiveSub: string | undefined;
  if (isFirstParty) {
    try {
      await jwtVerify(bearerToken, getJwks(claims.iss!), { issuer: claims.iss });
    } catch (err) {
      console.error('First-party token verification failed:', (err as Error).message);
      return {
        statusCode: 401,
        headers: { 'WWW-Authenticate': wwwAuthenticateHeader(baseUrl, tenantId, 'invalid_token') },
        body: JSON.stringify({ error: 'Invalid token' }),
      };
    }
    // The caller may be a trusted proxy (e.g. the chatbot's M2M client) acting
    // on behalf of an end-user via X-Auth0-Sub. Only honored when the verified
    // token's own sub is a configured trusted proxy — otherwise the header is
    // ignored (see TRUSTED_PROXY_SUBS above).
    const headerSub = headers['x-auth0-sub'] ?? headers['X-Auth0-Sub'];
    const delegated = !!(headerSub && claims.sub && TRUSTED_PROXY_SUBS.includes(claims.sub));
    effectiveSub = delegated ? headerSub : claims.sub;
    if (delegated) {
      console.log(`[mcp] trusted proxy ${claims.sub} acting on behalf of ${effectiveSub}`);
    }
    // First-party access is by creator OR assignment. Future-proofs shared/delegated
    // tenants: any user assigned to the tenant may operate on it, not just its creator.
    const isCreator = !!effectiveSub && tenant.created_by_sub === effectiveSub;
    const isAssigned = !isCreator && !!effectiveSub
      ? await isUserAssignedToTenant(effectiveSub, tenantId)
      : false;
    if (!effectiveSub || (!isCreator && !isAssigned)) {
      console.warn('[mcp] 403 first-party token: user is neither creator nor assigned', JSON.stringify({
        sub: claims.sub,
        effectiveSub,
        delegated,
      }));
      return { statusCode: 403, body: JSON.stringify({ error: 'Not authorized for this tenant' }) };
    }
  } else {
    // Third-party (e.g. Claude via CIMD + enterprise federation into the
    // tenant's own Auth0): verify against the tenant's issuer with the MCP URL
    // as audience — the RFC 8707 `resource` value clients take from our
    // protected-resource metadata. Authorization is by assignment: the
    // authenticated user (mapped back to their ciam identity) must be assigned
    // to this tenant in the assignment table. We deliberately do NOT gate on
    // resource-server scopes — every user of the shared ciam IdP could obtain
    // them, whereas assignment is per-tenant.
    const tenantIssuer = `https://${tenant.domain}/`;
    const resourceIdentifier = `${baseUrl}/mcp/${tenantId}`;
    try {
      await jwtVerify(bearerToken, getJwks(tenantIssuer), {
        issuer: tenantIssuer,
        audience: resourceIdentifier,
      });
    } catch (err) {
      console.error('Third-party token verification failed:', (err as Error).message);
      return {
        statusCode: 401,
        headers: { 'WWW-Authenticate': wwwAuthenticateHeader(baseUrl, tenantId, 'invalid_token') },
        body: JSON.stringify({ error: 'Invalid token' }),
      };
    }
    const identity = upstreamSub(claims.sub);
    const assigned = identity ? await isUserAssignedToTenant(identity, tenantId) : false;
    if (!assigned) {
      console.warn('403 third-party token: user not assigned to tenant', JSON.stringify({
        sub: claims.sub,
        identity,
        azp: claims['azp'],
      }));
      return {
        statusCode: 403,
        headers: { 'WWW-Authenticate': wwwAuthenticateHeader(baseUrl, tenantId, 'insufficient_scope') },
        body: JSON.stringify({ error: 'Not authorized for this tenant' }),
      };
    }
    effectiveSub = identity;
  }

  let managementClient: ManagementClientSecret;
  let managementToken: string;
  try {
    managementClient = await getManagementClientSecret(tenantId);
    managementToken = await getManagementToken(tenantId, managementClient);
  } catch (err) {
    console.error('Failed to obtain management token:', (err as Error).message);
    return { statusCode: 502, body: JSON.stringify({ error: 'Failed to reach Auth0 Management API' }) };
  }

  const server = buildServer({
    tenantId,
    domain: managementClient.domain,
    managementToken,
    effectiveSub,
  });
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);

  const bodyText = event.isBase64Encoded && event.body
    ? Buffer.from(event.body, 'base64').toString('utf-8')
    : event.body;

  // MCP's Streamable HTTP transport requires the client to accept both
  // application/json and text/event-stream — pass the caller's Accept header
  // through (falling back to both, since our own chatbot client may only send
  // application/json today).
  const accept = headers['accept'] ?? headers['Accept'] ?? 'application/json, text/event-stream';

  const request = new Request(`https://mcp.internal${event.rawPath ?? '/mcp'}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: accept },
    body: bodyText,
  });

  const response = await transport.handleRequest(request);
  const responseBody = await response.text();

  const responseHeaders: Record<string, string> = {};
  response.headers.forEach((value, key) => {
    responseHeaders[key] = value;
  });

  return {
    statusCode: response.status,
    headers: responseHeaders,
    body: responseBody,
  };
};
