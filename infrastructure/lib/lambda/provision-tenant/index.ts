import { createRemoteJWKSet, jwtVerify, decodeJwt } from 'jose';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import { DynamoDBClient, PutItemCommand } from '@aws-sdk/client-dynamodb';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';

// The OCI Vault reader/writer comes from the dvly-oci-secrets Lambda layer and
// is intentionally not bundled (see externalModules in apiStack.ts).
interface OciSecretsModule {
  configure(overrides: { privateKeyPem?: string }): void;
  getSecretByOcid(ocid: string): Promise<string>;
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

const TRUSTED_ISSUERS        = (process.env.TRUSTED_ISSUERS ?? '').split(',').filter(Boolean);
const TEAMS_SLUG              = process.env.TEAMS_SLUG!;
const TEAMS_API_KEY_SECRET_OCID = process.env.TEAMS_API_KEY_SECRET_OCID!;
const OCI_KEY_SSM_NAME        = process.env.OCI_KEY_SSM_NAME!;
// Teams API accepts only lowercase locality codes: us, jp, eu, au, uk, ca.
const DEFAULT_LOCALITY        = process.env.DEFAULT_LOCALITY ?? 'us';
// Dvly's own environment type. Teams only accepts "development" | "staging" |
// "production"; we expose the shorter dev/test/prod and map at the boundary so
// billing can split prod vs non-prod (see the Metronome migration plan).
const ALLOWED_REGIONS         = ['us', 'eu', 'au', 'jp', 'ca', 'uk'];
const ALLOWED_TYPES           = ['dev', 'test', 'prod'];
const DEFAULT_TYPE            = process.env.DEFAULT_TYPE ?? 'dev';
const TYPE_TO_ENV_TAG: Record<string, string> = { dev: 'development', test: 'staging', prod: 'production' };
const ENV_TAG_TO_TYPE: Record<string, string> = { development: 'dev', staging: 'test', production: 'prod' };
const TEAMS_BASE              = `https://${TEAMS_SLUG}.teams.auth0.com`;
// Truested proxy identities (Auth0 subs, e.g. the chatbot's M2M client) that may
// delegate creation ownership on behalf of the actual end-user via X-Auth0-Sub /
// X-Auth0-Email headers. All other callers are attributed from their own token.
const TRUSTED_PROXY_SUBS      = (process.env.TRUSTED_PROXY_SUBS ?? '').split(',').map(s => s.trim()).filter(Boolean);
const TENANT_MAP_TABLE        = process.env.TENANT_MAP_TABLE ?? 'dvly-user-tenant-map';

// Auth0 Teams API requires admin_email to be an existing member of the team.
// Phone-only signups have no email claim, so we use a fixed team admin for now.
const TEAMS_ADMIN_EMAIL = 'matthew.keith.carter@gmail.com';

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamoClient   = new DynamoDBClient({ region });
const ebClient       = new EventBridgeClient({ region });
const TENANT_TABLE   = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';

// OCI secret name for a tenant's management_client credentials. OCI secret
// names allow only [A-Za-z0-9._-], so we use dots instead of slashes.
const TENANT_SECRET_PREFIX = 'auth0.tenants.';
const tenantSecretName = (tenantId: string) => `${TENANT_SECRET_PREFIX}${tenantId}`;

// ── Metronome / Stripe (Dvly customer provisioning) ──────────────────────────
// A Dvly customer (the Auth0 user who onboards) can own MANY Auth0 tenants, so
// the billing customer is created once per Dvly customer — never once per
// tenant. On each provision we look the customer up by ingest alias (the
// owner's sub) and reuse it, creating it only when it does not exist yet. Both
// API roles use their own OCI-held token: the writer token manages customers,
// the ingest token is only used by the meter. These calls are non-fatal.
const METRONOME_BASE_URL            = process.env.METRONOME_BASE_URL ?? 'https://api.metronome.com';
const METRONOME_CUSTOMER_TOKEN_OCID = process.env.METRONOME_CUSTOMER_TOKEN_OCID ?? '';
// Stripe secret key OCID — used to pair a Stripe customer with a new Dvly
// customer (see auth0-signup-meter's deploy-params.yaml for the same secret).
const STRIPE_CUSTOMER_SECRET_OCID   = process.env.STRIPE_CUSTOMER_SECRET_OCID ?? '';
const STRIPE_BASE_URL               = 'https://api.stripe.com';

// OCI secrets are cached per-OCID per container (the layer already caches
// internally, but this avoids re-entering initOci for every lookup).
const _secretCache = new Map<string, Promise<string>>();
function ociSecret(ocid: string): Promise<string> {
  let p = _secretCache.get(ocid);
  if (!p) {
    p = (async () => {
      await initOci();
      return ociSecrets.getSecretByOcid(ocid);
    })();
    _secretCache.set(ocid, p);
  }
  return p;
}

async function httpJson(
  method: string, url: string, token: string, body?: string, contentType = 'application/json',
) {
  const res = await fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body !== undefined ? { 'content-type': contentType } : {}),
    },
    ...(body !== undefined ? { body } : {}),
  });
  const text = await res.text();
  let parsed: unknown;
  try { parsed = text ? JSON.parse(text) : undefined; } catch { /* non-JSON */ }
  return { status: res.status, ok: res.ok, text, parsed };
}

// Find an existing Metronome customer by ingest alias. Tries each alias in turn
// (the owner's Auth0 sub first, then email) so a customer created under either
// identity is reused rather than duplicated. Returns its Metronome UUID.
async function findMetronomeCustomerByAliases(aliases: string[]): Promise<string | undefined> {
  if (!METRONOME_CUSTOMER_TOKEN_OCID) return undefined;
  const token = await ociSecret(METRONOME_CUSTOMER_TOKEN_OCID);
  for (const alias of aliases) {
    if (!alias) continue;
    const url = `${METRONOME_BASE_URL}/v1/customers?ingest_alias=${encodeURIComponent(alias)}&limit=1`;
    const res = await httpJson('GET', url, token);
    if (!res.ok) throw new Error(`metronome list ${res.status}: ${res.text.slice(0, 200)}`);
    const data = (res.parsed as { data?: Array<{ id?: string }> } | undefined)?.data;
    if (Array.isArray(data) && data.length && data[0]?.id) return data[0].id;
  }
  return undefined;
}

async function createMetronomeCustomer(name: string, aliases: string[]): Promise<string> {
  const token = await ociSecret(METRONOME_CUSTOMER_TOKEN_OCID);
  const res = await httpJson(
    'POST', `${METRONOME_BASE_URL}/v1/customers`, token,
    JSON.stringify({ name, ingest_aliases: aliases }),
  );
  if (!res.ok) throw new Error(`metronome create ${res.status}: ${res.text.slice(0, 200)}`);
  const id = (res.parsed as { data?: { id?: string } } | undefined)?.data?.id;
  if (!id) throw new Error('metronome create returned no customer id');
  return id;
}

async function createStripeCustomer(name: string, email: string | undefined, sub: string): Promise<string> {
  const token = await ociSecret(STRIPE_CUSTOMER_SECRET_OCID);
  const params = new URLSearchParams();
  if (email) params.set('email', email);
  params.set('name', name);
  params.set('description', `Dvly customer ${sub}`);
  const res = await httpJson(
    'POST', `${STRIPE_BASE_URL}/v1/customers`, token,
    params.toString(), 'application/x-www-form-urlencoded',
  );
  if (!res.ok) throw new Error(`stripe create ${res.status}: ${res.text.slice(0, 200)}`);
  const id = (res.parsed as { id?: string } | undefined)?.id;
  if (!id) throw new Error('stripe create returned no customer id');
  return id;
}

interface DvlyCustomer {
  metronomeCustomerId?: string;
  stripeCustomerId?:   string;
  created: boolean;
}

// Locate (or create) the billing customer for a Dvly customer. Idempotent:
// the Metronome lookup by ingest alias short-circuits the create, and the
// ingest aliases are set to [sub, email] so usage can later be keyed by either.
async function ensureDvlyCustomer(sub: string, email: string | undefined): Promise<DvlyCustomer> {
  const out: DvlyCustomer = { created: false };
  if (!METRONOME_CUSTOMER_TOKEN_OCID) {
    console.warn('[provision] METRONOME_CUSTOMER_TOKEN_OCID not set; skipping customer provisioning');
    return out;
  }

  const name = email || sub;
  const aliases = [sub, ...(email ? [email] : [])].filter(Boolean);

  let metronomeCustomerId = await findMetronomeCustomerByAliases(aliases);
  if (!metronomeCustomerId) {
    metronomeCustomerId = await createMetronomeCustomer(name, aliases);
    out.created = true;
    // Pair a Stripe customer with a brand-new Dvly customer (only on create).
    if (STRIPE_CUSTOMER_SECRET_OCID) {
      try {
        out.stripeCustomerId = await createStripeCustomer(name, email, sub);
      } catch (err) {
        console.warn('[provision] stripe customer create failed:', (err as Error).message);
      }
    }
  }

  out.metronomeCustomerId = metronomeCustomerId;
  return out;
}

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

// Full scope list confirmed working against strategic-teams-poc1
const ELEVATED_SCOPES = [
  'read:client_grants',  'create:client_grants',  'update:client_grants',
  'read:clients',        'create:clients',        'update:clients',        'delete:clients',
  'read:client_keys',    'create:client_keys',    'update:client_keys',
  'read:connections',    'create:connections',    'update:connections',    'delete:connections',
  'read:connections_options', 'update:connections_options',
  'read:resource_servers','create:resource_servers','update:resource_servers',
  'read:actions',        'create:actions',        'update:actions',        'delete:actions',
  'read:triggers',       'update:triggers',
  'read:rules',          'create:rules',          'update:rules',          'delete:rules',
  'read:hooks',          'create:hooks',          'update:hooks',
  'read:logs',           'read:users',
  'read:tenant_settings', 'update:tenant_settings',
  'read:prompts',        'update:prompts',
  'read:branding',       'update:branding',
  'read:email_templates','update:email_templates',
  'read:email_provider', 'create:email_provider', 'update:email_provider',
  'read:custom_domains', 'create:custom_domains', 'update:custom_domains',
  'read:organizations',  'create:organizations',  'update:organizations',
  'read:log_streams',    'create:log_streams',    'update:log_streams',    'delete:log_streams',
  'read:portals',        'create:portals',        'update:portals',        'delete:portals',
  'read:forms',          'create:forms',          'update:forms',
];

// Cached across warm Lambda invocations — fetched once per cold start
let cachedApiKey: string | null = null;

async function getTeamsApiKey(): Promise<string> {
  if (cachedApiKey) return cachedApiKey;
  await initOci();
  cachedApiKey = await ociSecrets.getSecretByOcid(TEAMS_API_KEY_SECRET_OCID);
  return cachedApiKey;
}

// JWKS cache — reused across warm invocations
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
function getJwks(issuer: string) {
  if (!jwksCache.has(issuer)) {
    jwksCache.set(issuer, createRemoteJWKSet(new URL('.well-known/jwks.json', issuer)));
  }
  return jwksCache.get(issuer)!;
}

async function teamsAuth() {
  const apiKey = await getTeamsApiKey();
  return { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };
}

interface TenantRequest {
  tenant_name?:     string;
  region?:          string;
  type?:            string;
  locality?:        string;
  environment_tag?: string;
  agent?:           string;   // coding agent slug chosen during pre-flight prompt
  enable_idv?:      boolean;  // IDV opt-in confirmed during pre-flight prompt
  custom_domain_hostname?: string;
}

interface ManagementClient {
  client_id:     string;
  client_secret: string;
}

interface CreatedTenant {
  tenant_id:         string;
  tenant_name:       string;
  domain:            string;
  management_client: ManagementClient;
}

async function createTenant(payload: {
  tenant_name?:     string;
  admin_email:      string;
  locality:         string;
  environment_tag:  string;
}): Promise<CreatedTenant> {
  const res = await fetch(`${TEAMS_BASE}/api/v1/tenants`, {
    method: 'POST',
    headers: await teamsAuth(),
    body: JSON.stringify(payload),
  });
  const body = await res.json() as CreatedTenant & { status?: number; title?: string; type?: string };
  if (res.status === 409) {
    // Always log the raw body — the Teams API distinguishes a genuine name
    // conflict from other 409s (e.g. quota) only in the response payload.
    console.error('Teams create 409:', JSON.stringify(body));
    if (body.type === 'TENANT_NAME_ALREADY_EXISTS') {
      const err = new Error('Tenant name already exists') as Error & { statusCode: number };
      err.statusCode = 409;
      throw err;
    }
    const err = new Error(`Tenant creation conflict: ${body.title ?? JSON.stringify(body)}`) as Error & { statusCode: number };
    err.statusCode = 502;
    throw err;
  }
  if (!res.ok) {
    throw new Error(`Create tenant failed ${res.status}: ${JSON.stringify(body)}`);
  }
  return body;
}

async function elevateManagementClient(domain: string, clientId: string, clientSecret: string) {
  // Bootstrap exchange with the two scopes Auth0 grants by default
  const tokenRes = await fetch(`https://${domain}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id:     clientId,
      client_secret: clientSecret,
      audience:      `https://${domain}/api/v2/`,
      grant_type:    'client_credentials',
    }),
  });
  const { access_token } = await tokenRes.json() as { access_token: string };

  // Find the client-grant to patch
  const grantsRes = await fetch(
    `https://${domain}/api/v2/client-grants?client_id=${encodeURIComponent(clientId)}`,
    { headers: { Authorization: `Bearer ${access_token}` } },
  );
  const grants = await grantsRes.json() as Array<{ id: string }>;
  if (!grants.length) throw new Error('No client-grant found to elevate');

  // Patch to full scope list
  const patchRes = await fetch(`https://${domain}/api/v2/client-grants/${grants[0].id}`, {
    method: 'PATCH',
    headers: { Authorization: `Bearer ${access_token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ scope: ELEVATED_SCOPES }),
  });
  if (!patchRes.ok) {
    const body = await patchRes.text();
    throw new Error(`Grant elevation failed ${patchRes.status}: ${body}`);
  }
}

async function assertTenantNameAvailable(tenantName: string) {
  // Friendly names cannot be reused (including deactivated tenants). Table is small; scan is acceptable.
  const { ScanCommand } = await import('@aws-sdk/client-dynamodb');
  const res = await dynamoClient.send(new ScanCommand({
    TableName: TENANT_TABLE,
    ProjectionExpression: 'tenant_id, tenant_name, #s',
    FilterExpression: 'tenant_name = :n',
    ExpressionAttributeNames: { '#s': 'status' },
    ExpressionAttributeValues: { ':n': { S: tenantName } },
  }));
  const existing = (res.Items || []).find(i => (i.tenant_name?.S || '') === tenantName);
  if (existing) {
    const status = existing.status?.S || 'unknown';
    const err = new Error(`Tenant name "${tenantName}" is not available (status: ${status}). Friendly names cannot be reused.`) as Error & { statusCode?: number };
    err.statusCode = 409;
    throw err;
  }
}

async function writeProvisioningStatus(
  tenantId: string, tenantName: string, domain: string,
  createdBySub: string, createdByEmail: string, createdByPhone: string | undefined,
  region: string, type: string,
  billing?: { metronomeCustomerId?: string; stripeCustomerId?: string },
  agent?: string, enableIdv?: boolean, customDomainHostname?: string,
) {
  await dynamoClient.send(new PutItemCommand({
    TableName: TENANT_TABLE,
    Item: {
      tenant_id:        { S: tenantId },
      tenant_name:      { S: tenantName },
      domain:           { S: domain },
      region:           { S: region },
      type:             { S: type },
      status:           { S: 'provisioning' },
      // Denormalised billing-customer ids (a Dvly customer owns many tenants).
      ...(billing?.metronomeCustomerId ? { metronome_customer_id: { S: billing.metronomeCustomerId } } : {}),
      ...(billing?.stripeCustomerId   ? { stripe_customer_id:   { S: billing.stripeCustomerId }   } : {}),
      created_by_sub:   { S: createdBySub },
      created_by_email: { S: createdByEmail },
      ...(createdByPhone ? { created_by_phone: { S: createdByPhone } } : {}),
      ...(agent ? { agent: { S: agent } } : {}),
      enable_idv:       { BOOL: !!enableIdv },
      custom_domain_skipped: { BOOL: !customDomainHostname },
      ...(customDomainHostname ? { custom_domain_hostname: { S: customDomainHostname } } : {}),
      created_at:       { S: new Date().toISOString() },
    },
  }));
}

// Record ownership: the creating user is authorized against their tenant in the
// same table (`dvly-user-tenant-map`) the API authorizer and chatbot tenant
// resolver read from, so they can immediately query status and use the MCP tools.
async function writeOwnership(tenantId: string, userId: string, email: string) {
  await dynamoClient.send(new PutItemCommand({
    TableName: TENANT_MAP_TABLE,
    Item: {
      userId:     { S: userId },
      tenantId:   { S: tenantId },
      ...(email ? { note: { S: `Owned by ${email}; provisioned via streaming-reporting` } } : {}),
      granted_at: { S: new Date().toISOString() },
    },
  }));
}

async function publishTenantProvisioned(tenantId: string, domain: string, region: string, type: string, agent?: string, enableIdv?: boolean, customDomainHostname?: string) {
  await ebClient.send(new PutEventsCommand({
    Entries: [{
      Source:       'auth0.provisioner',
      DetailType:   'tenant.provisioned',
      Detail:       JSON.stringify({ tenant_id: tenantId, domain, region, type, agent, enable_idv: !!enableIdv, custom_domain_hostname: customDomainHostname, custom_domain_skipped: !customDomainHostname }),
      EventBusName: 'default',
    }],
  }));
}

async function storeManagementClient(
  tenantId: string,
  tenantName: string,
  domain: string,
  mc: ManagementClient,
  createdBySub: string,
  createdByEmail: string,
  createdByPhone: string | undefined,
  region: string,
  type: string,
) {
  await initOci();
  await ociSecrets.createOrUpdateSecret({
    name: tenantSecretName(tenantId),
    description: `Management API credentials for Auth0 tenant ${tenantName}`,
    value: JSON.stringify({
      client_id:        mc.client_id,
      client_secret:    mc.client_secret,
      domain,
      tenant_name:      tenantName,
      region,
      type,
      created_by_sub:   createdBySub,
      created_by_email: createdByEmail,
      ...(createdByPhone ? { created_by_phone: createdByPhone } : {}),
      created_at:       new Date().toISOString(),
    }),
    metadata: {
      'auth0-tenant-id':   tenantId,
      'auth0-tenant-name': tenantName,
      // OCI freeform tag values disallow '|' and other characters that can appear in Auth0 sub claims (e.g. "github|123")
      'created-by':        createdBySub.replace(/[^\w\s.:/=+\-@]/g, '-'),
    },
  });
}

function response(statusCode: number, body: unknown) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
    body: JSON.stringify(body),
  };
}

interface LambdaEvent {
  headers:         Record<string, string>;
  body?:           string | null;
  requestContext?: unknown;
}

export const handler = async (event: LambdaEvent) => {
  // 1. Validate JWT and extract identity
  const authHeader = event.headers['authorization'] ?? event.headers['Authorization'] ?? '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  if (!token) return response(401, { error: 'Missing Authorization header' });

  let sub: string | undefined;
  let email: string | undefined;
  let phone: string | undefined;
  let tokenIss: string | undefined;

  try {
    tokenIss = decodeJwt(token).iss;
  } catch {
    return response(401, { error: 'Invalid JWT' });
  }

  let verified = false;
  for (const issuer of TRUSTED_ISSUERS) {
    try {
      const { payload } = await jwtVerify(token, getJwks(issuer), { issuer });
      sub   = payload.sub;
      email = payload.email as string | undefined;
      phone = payload.phone_number as string | undefined;
      verified = true;
      break;
    } catch {
      continue;
    }
  }

  if (!verified || !sub) {
    return response(401, { error: `Untrusted issuer: ${tokenIss}` });
  }

  // 2. Parse request body
  let req: TenantRequest = {};
  try {
    if (event.body) req = JSON.parse(event.body);
  } catch {
    return response(400, { error: 'Invalid JSON body' });
  }

  // 2b. Resolve billing-relevant attributes (region + type). `region` is the
  // Auth0 locality (us/eu/...) and `type` is Dvly's dev|test|prod, mapped to the
  // Teams environment_tag enum (development|staging|production). Both are stored
  // on the tenant so downstream billing can emit the right Metronome metrics.
  const locality       = (req.region ?? req.locality ?? DEFAULT_LOCALITY).toLowerCase();
  if (!ALLOWED_REGIONS.includes(locality)) {
    return response(400, { error: `Invalid region '${locality}' (allowed: ${ALLOWED_REGIONS.join(', ')})` });
  }
  let type = (req.type ?? '').toLowerCase();
  if (!type && req.environment_tag) type = ENV_TAG_TO_TYPE[req.environment_tag.toLowerCase()] ?? '';
  if (!type) type = DEFAULT_TYPE;
  if (!ALLOWED_TYPES.includes(type)) {
    return response(400, { error: `Invalid type '${type}' (allowed: ${ALLOWED_TYPES.join(', ')})` });
  }
  const environment_tag = TYPE_TO_ENV_TAG[type];
  const region = locality;

  // A trusted proxy (e.g. the chatbot backend) may create on behalf of an
  // authenticated end-user and pass their identity via headers. Only honored
  // when the *verified token* belongs to a configured trusted proxy sub — an
  // ordinary caller's headers are ignored and they are attributed normally.
  const headerSub   = event.headers?.['x-auth0-sub'] ?? event.headers?.['X-Auth0-Sub'] ?? event.headers?.['x-Auth0-Sub'];
  const headerEmail = event.headers?.['x-auth0-email'] ?? event.headers?.['X-Auth0-Email'] ?? event.headers?.['x-Auth0-Email'];
  const delegated = !!(headerSub && TRUSTED_PROXY_SUBS.includes(sub!));
  const effectiveSub   = delegated ? headerSub : sub;
  const effectiveEmail = delegated
    ? (headerEmail ?? email ?? TEAMS_ADMIN_EMAIL)
    : (email ?? TEAMS_ADMIN_EMAIL);
  if (delegated) {
    console.log('[provision] trusted proxy:', sub, 'creating on behalf of:', effectiveSub, effectiveEmail);
  }

  try {
    if (req.tenant_name) await assertTenantNameAvailable(req.tenant_name);
    // 3. Create tenant
    const tenant = await createTenant({
      ...(req.tenant_name ? { tenant_name: req.tenant_name } : {}),
      admin_email:    TEAMS_ADMIN_EMAIL,
      locality,
      environment_tag,
    });

    // 4. Store management credentials in Secrets Manager
    await storeManagementClient(
      tenant.tenant_id, tenant.tenant_name, tenant.domain,
      tenant.management_client, effectiveSub, effectiveEmail, phone, region, type,
    );

    // 5. Self-elevate management_client to full Terraform-level scopes
    await elevateManagementClient(
      tenant.domain, tenant.management_client.client_id, tenant.management_client.client_secret,
    );

    // 5b. Ensure the Dvly (Metronome/Stripe) customer exists for this owner.
    // A Dvly customer can own many tenants, so this is lookup-first and
    // idempotent — and it must never fail tenant provisioning.
    let dvlyCustomer: DvlyCustomer = { created: false };
    try {
      dvlyCustomer = await ensureDvlyCustomer(effectiveSub, effectiveEmail);
      if (dvlyCustomer.metronomeCustomerId) {
        console.log('[provision] dvly customer:', dvlyCustomer.metronomeCustomerId, 'created:', dvlyCustomer.created);
      }
    } catch (err) {
      console.warn('[provision] dvly customer provisioning failed:', (err as Error).message);
    }

    // 6. Write provisioning status to DynamoDB
    await writeProvisioningStatus(
      tenant.tenant_id, tenant.tenant_name, tenant.domain, effectiveSub, effectiveEmail, phone, region, type,
      dvlyCustomer, req.agent, req.enable_idv, req.custom_domain_hostname,
    );

    // 6b. Record ownership so the owner can query status and use MCP tools
    await writeOwnership(tenant.tenant_id, effectiveSub, effectiveEmail);

    // 7. Publish event so configure Lambda can pick up async configuration
    await publishTenantProvisioned(tenant.tenant_id, tenant.domain, region, type, req.agent, req.enable_idv, req.custom_domain_hostname);

    // 8. Return 202 — configuration continues asynchronously
    return response(202, {
      tenant_id:   tenant.tenant_id,
      tenant_name: tenant.tenant_name,
      domain:      tenant.domain,
      region,
      type,
      custom_domain_hostname: req.custom_domain_hostname ?? null,
      status:      'provisioning',
    });

  } catch (err) {
    const e = err as Error & { statusCode?: number };
    console.error('Provisioning error:', e.message);
    if (e.statusCode === 409) {
      return response(409, { error: e.message });
    }
    return response(500, { error: 'Tenant provisioning failed', detail: e.message });
  }
};
