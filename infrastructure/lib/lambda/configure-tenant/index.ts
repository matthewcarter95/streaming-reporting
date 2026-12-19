import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import { DynamoDBClient, UpdateItemCommand } from '@aws-sdk/client-dynamodb';
import {
  EventBridgeClient,
  ListEventSourcesCommand,
  CreateEventBusCommand,
  PutRuleCommand,
  PutTargetsCommand,
} from '@aws-sdk/client-eventbridge';

// The OCI Vault reader comes from the dvly-oci-secrets Lambda layer and is
// intentionally not bundled (see externalModules in apiStack.ts).
interface OciSecretsModule {
  configure(overrides: { privateKeyPem?: string }): void;
  getSecretByOcid(ocid: string): Promise<string>;
  getSecretByName(name: string): Promise<string>;
  waitForSecretByName?(name: string): Promise<string>;
}
// eslint-disable-next-line @typescript-eslint/no-var-requires
const ociSecrets = require('dvly-oci-secrets') as OciSecretsModule;

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamoClient  = new DynamoDBClient({ region });

const TENANT_TABLE                = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';
const PERSONA_API_KEY_SECRET_OCID = process.env.PERSONA_API_KEY_SECRET_OCID!;
const OCI_KEY_SSM_NAME            = process.env.OCI_KEY_SSM_NAME!;
const SES_SMTP_SSM_NAME           = process.env.SES_SMTP_SSM_NAME ?? '';
const PERSONA_DOMAIN              = process.env.PERSONA_DOMAIN ?? 'withpersona.com';
const PERSONA_INQUIRY_TEMPLATE_ID = process.env.PERSONA_INQUIRY_TEMPLATE_ID!;
const EVENTBRIDGE_AWS_ACCOUNT_ID  = process.env.EVENTBRIDGE_AWS_ACCOUNT_ID ?? '223778538359';
const EVENTBRIDGE_AWS_REGION      = process.env.EVENTBRIDGE_AWS_REGION ?? 'us-east-1';

// Analytics pipeline sink: the Firehose delivery stream and the EventBridge role
// that is allowed to put records into it (see ingestStack.ts).
const DELIVERY_STREAM_ARN =
  process.env.DELIVERY_STREAM_ARN ??
  `arn:aws:firehose:${EVENTBRIDGE_AWS_REGION}:${EVENTBRIDGE_AWS_ACCOUNT_ID}:deliverystream/auth0-events-analytics`;
const EB_FIREHOSE_ROLE_ARN =
  process.env.EB_FIREHOSE_ROLE_ARN ??
  `arn:aws:iam::${EVENTBRIDGE_AWS_ACCOUNT_ID}:role/auth0-analytics-eb-firehose-role`;
// Auth0 names each partner event source:
//   aws.partner/auth0.com/<tenant-name>-<uuid>/auth0.logs
const PARTNER_EVENT_SOURCE_PREFIX = 'aws.partner/auth0.com/';
const PARTNER_EVENT_SOURCE_SUFFIX = '/auth0.logs';

const eventBridgeClient = new EventBridgeClient({ region: EVENTBRIDGE_AWS_REGION });

// ── Third-party MCP / federation config ────────────────────────────────────
// Public base URL of the MCP server; a tenant's OAuth resource identifier is
// `${MCP_RESOURCE_BASE_URL}/mcp/${tenantId}` and MUST match the URL the
// mcp-tenant Lambda validates as `aud` (see apiStack.ts).
const MCP_RESOURCE_BASE_URL = process.env.MCP_RESOURCE_BASE_URL ?? '';

// Third-party MCP clients registered via CIMD (Client Identity Metadata Document).
// All supported agent URLs are defined here so any can be registered on demand —
// either at provisioning time (for the user's chosen agent) or later via MCP tools.
//
// Claude Desktop / Claude Code — Anthropic's official MCP OAuth CIMD
const CLAUDE_CIMD_URL   = process.env.CLAUDE_CIMD_URL   ?? 'https://claude.ai/oauth/claude-code-client-metadata';
const CLAUDE_WEB_CIMD_URL = process.env.CLAUDE_WEB_CIMD_URL ?? 'https://claude.ai/oauth/mcp-oauth-client-metadata';
// VS Code GitHub Copilot extension
const VSCODE_CIMD_URL   = process.env.VSCODE_CIMD_URL   ?? 'https://vscode.dev/oauth/client-metadata.json';
// GitHub Copilot CLI
const COPILOT_CIMD_URL  = process.env.COPILOT_CIMD_URL  ?? 'https://github.com/copilot/cli/client-metadata.json';
// Zed editor
const ZED_CIMD_URL      = process.env.ZED_CIMD_URL      ?? 'https://zed.dev/oauth/client-metadata.json';

// Map from the agent slug the chat collects (provision prompt) to its CIMD URL.
// 'unknown' and undefined both fall through to Claude as the default.
const AGENT_CIMD_MAP: Record<string, string> = {
  claude:  CLAUDE_CIMD_URL,
  vscode:  VSCODE_CIMD_URL,
  copilot: COPILOT_CIMD_URL,
  zed:     ZED_CIMD_URL,
};
// Enterprise OIDC connector: federate the tenant to our own ciam tenant using a
// shared OIDC app registered in ciam (client_id + OCI-stored client_secret).
const CIAM_OIDC_DISCOVERY_URL        = process.env.CIAM_OIDC_DISCOVERY_URL ?? 'https://ciam.dvlysolutions.com/.well-known/openid-configuration';
const CIAM_OIDC_CLIENT_ID            = process.env.CIAM_OIDC_CLIENT_ID ?? '';
const CIAM_OIDC_CLIENT_SECRET_OCID   = process.env.CIAM_OIDC_CLIENT_SECRET_OCID ?? '';

const MCP_RESOURCE_SERVER_NAME = 'Dvly MCP Server';
const MCP_SCOPES = [
  { value: 'auth0:read',  description: 'Read Auth0 tenant resources through the MCP server.' },
  { value: 'auth0:write', description: 'Modify Auth0 tenant resources through the MCP server.' },
];
const CIAM_OIDC_CONNECTION_NAME = 'dvly-solutions';

// OCI secret name for a tenant's management_client credentials (see provision-tenant).
const TENANT_SECRET_PREFIX = 'auth0.tenants.';
const tenantSecretName = (tenantId: string) => `${TENANT_SECRET_PREFIX}${tenantId}`;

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

// ── Rate-limit helpers ─────────────────────────────────────────────────────
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

// Execute an array of async tasks one at a time, with an optional delay between
// each. Used to spread Management API calls that would otherwise burst in parallel
// and hit the per-tenant rate limit (429).
async function sequential<T>(
  tasks: Array<() => Promise<T>>,
  delayMs = 0,
): Promise<T[]> {
  const results: T[] = [];
  for (let i = 0; i < tasks.length; i++) {
    if (i > 0 && delayMs > 0) await sleep(delayMs);
    results.push(await tasks[i]());
  }
  return results;
}

// Retry a single async call up to maxAttempts times on HTTP 429 (or when the
// thrown error message contains "429" / "rate limit"), using exponential backoff.
async function withRetry<T>(
  fn: () => Promise<T>,
  maxAttempts = 4,
  baseDelayMs = 2000,
): Promise<T> {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      const msg = (err as Error).message ?? '';
      const isRateLimit = /429|rate.?limit|too many requests/i.test(msg);
      if (!isRateLimit || attempt === maxAttempts) throw err;
      const delay = baseDelayMs * Math.pow(2, attempt - 1);
      console.warn(`Rate limit hit (attempt ${attempt}/${maxAttempts}), retrying in ${delay}ms…`);
      await sleep(delay);
    }
  }
  throw new Error('withRetry: exhausted (should be unreachable)');
}


const PORTAL_APP_NAME = 'd-tenant-portal-app';
const PORTAL_NAME     = 'd-tenant-portal';
const PORTAL_SLUG     = 'd-tenant-portal';
const PASSKEY_OTP_CONNECTION_NAME = 'passkey-email-otp';

interface ManagementClientSecret {
  client_id:         string;
  client_secret:     string;
  domain:            string;
  tenant_name:       string;
  created_by_email?: string;
}

interface EventBridgeDetail {
  tenant_id:   string;
  domain:      string;
  enable_idv?: boolean;
  // Slug of the coding agent the user selected during provisioning prompts.
  // Determines which single CIMD client is registered at provision time.
  // Additional agents can be registered later via MCP tools.
  agent?:      string;
  custom_domain_hostname?: string;
  custom_domain_skipped?: boolean;
}

// Cached across warm invocations — this tenant's secret never changes mid-flight
let cachedPersonaApiKey: string | null = null;

async function getPersonaApiKey(): Promise<string> {
  if (cachedPersonaApiKey) return cachedPersonaApiKey;
  await initOci();
  cachedPersonaApiKey = await ociSecrets.getSecretByOcid(PERSONA_API_KEY_SECRET_OCID);
  return cachedPersonaApiKey;
}

async function getManagementClient(tenantId: string): Promise<ManagementClientSecret> {
  await initOci();
  const name = tenantSecretName(tenantId);
  // The secret may still be CREATING when this event arrives (the provisioner
  // writes it and emits the event synchronously), so poll for it to appear.
  const value = ociSecrets.waitForSecretByName
    ? await ociSecrets.waitForSecretByName(name)
    : await ociSecrets.getSecretByName(name);
  return JSON.parse(value) as ManagementClientSecret;
}

async function getAccessToken(domain: string, clientId: string, clientSecret: string): Promise<string> {
  const res = await fetch(`https://${domain}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_id:     clientId,
      client_secret: clientSecret,
      audience:      `https://${domain}/api/v2/`,
      grant_type:    'client_credentials',
    }),
  });
  if (!res.ok) {
    throw new Error(`Token exchange failed ${res.status}: ${await res.text()}`);
  }
  const { access_token } = await res.json() as { access_token: string };
  return access_token;
}

function mgmtHeaders(accessToken: string) {
  return { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' };
}

async function findActionByName(domain: string, accessToken: string, name: string): Promise<string | undefined> {
  const res = await fetch(`https://${domain}/api/v2/actions/actions?triggerId=post-login`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`List actions failed ${res.status}: ${await res.text()}`);
  }
  const body = await res.json() as { actions: Array<{ id: string; name: string }> };
  return body.actions.find(a => a.name === name)?.id;
}

async function createAction(
  domain: string, accessToken: string,
  name: string, code: string, secrets: Array<{ name: string; value: string }>,
): Promise<string> {
  // Idempotent: a prior partial run may have already created this action.
  const existingId = await findActionByName(domain, accessToken, name);
  if (existingId) {
    await waitForActionBuilt(domain, accessToken, existingId, name);
    return existingId;
  }

  const res = await fetch(`https://${domain}/api/v2/actions/actions`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      name,
      supported_triggers: [{ id: 'post-login', version: 'v3' }],
      code,
      dependencies: [{ name: 'axios', version: '1.20.0' }],
      secrets,
      runtime: 'node18',
      deploy: true,
    }),
  });
  if (!res.ok) {
    throw new Error(`Create action "${name}" failed ${res.status}: ${await res.text()}`);
  }
  const body = await res.json() as { id: string };
  await waitForActionBuilt(domain, accessToken, body.id, name);
  return body.id;
}

// deploy:true on create triggers an async build — the action can't be bound
// to a trigger until its build finishes (status transitions pending/building -> built).
async function waitForActionBuilt(
  domain: string, accessToken: string, actionId: string, name: string,
): Promise<void> {
  const maxAttempts = 10;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const res = await fetch(`https://${domain}/api/v2/actions/actions/${actionId}`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      throw new Error(`Check action "${name}" build status failed ${res.status}: ${await res.text()}`);
    }
    const action = await res.json() as { status: string };
    if (action.status === 'built') return;
    if (action.status === 'failed') {
      throw new Error(`Action "${name}" build failed`);
    }
    if (attempt < maxAttempts) {
      await new Promise(r => setTimeout(r, 2000));
    }
  }
  throw new Error(`Action "${name}" did not finish building in time`);
}

const PERSONA_INQUIRY_LOOKUP_CODE = `
const axios = require('axios');

exports.onExecutePostLogin = async (event, api) => {
  const inquiryId = event.user.app_metadata.personaInquiryId;

  // No existing inquiry — user has not been verified yet. Redirect to IDV flow.
  if (!inquiryId) {
    const idvUrl = event.secrets.IDV_REDIRECT_URL;
    if (idvUrl) {
      api.redirect.sendUserTo(idvUrl, {
        query: { state: event.transaction.state }
      });
    } else {
      api.access.deny('identity_verification_required',
        'Identity verification is required to access this application.');
    }
    return;
  }

  // Inquiry exists — look it up and sync the results to app_metadata.
  const domain = event.secrets.PERSONA_DOMAIN;
  const expectedTemplateId = event.secrets.PERSONA_INQUIRY_TEMPLATE_ID;

  const options = {
    headers: {
      'Accept': 'application/json',
      'Content-type': 'application/json',
      'Persona-Version': '2023-01-05',
      'Authorization': 'Bearer ' + event.secrets.PERSONA_API_KEY
    }
  };

  const inquiryUrl = 'https://' + domain + '/api/v1/inquiries/' + inquiryId;
  const inquiryResponse = await axios.get(inquiryUrl, options);
  const inquiry = inquiryResponse.data.data;

  const actualTemplateId = inquiry.relationships['inquiry-template']
    && inquiry.relationships['inquiry-template'].data
    && inquiry.relationships['inquiry-template'].data.id;

  if (expectedTemplateId && actualTemplateId !== expectedTemplateId) {
    console.log(
      'Inquiry template mismatch. expected=' + expectedTemplateId + ' actual=' + actualTemplateId
    );
    api.user.setAppMetadata('PersonaInquiryTemplateMismatch', true);
    api.access.deny('identity_verification_template_mismatch',
      'Identity verification completed with an unexpected template.');
    return;
  }

  const verificationData = inquiry.relationships.verifications
    && inquiry.relationships.verifications.data;

  if (verificationData && verificationData.length > 0) {
    api.user.setAppMetadata('GovDataUsed', verificationData);
  } else {
    api.user.setAppMetadata('GovDataUsed', 'NONE');
  }

  const accountId = inquiry.relationships.account
    && inquiry.relationships.account.data
    && inquiry.relationships.account.data.id;

  if (accountId) {
    api.user.setAppMetadata('PersonaAccountId', accountId);
  }
};
`;

const PERSONA_ACCOUNT_SYNC_CODE = `
const axios = require('axios');

exports.onExecutePostLogin = async (event, api) => {
  const accountId = event.user.app_metadata.PersonaAccountId;
  if (!accountId) {
    console.log('No PersonaAccountId on user; skipping Persona account sync.');
    return;
  }

  const domain = event.secrets.PERSONA_DOMAIN;
  const url = 'https://' + domain + '/api/v1/accounts/' + accountId;

  const options = {
    headers: {
      'Accept': 'application/json',
      'Content-type': 'application/json',
      'Persona-Version': '2023-01-05',
      'Authorization': 'Bearer ' + event.secrets.PERSONA_API_KEY
    }
  };

  const attributes = {
    'name-first': event.user.given_name,
    'name-last': event.user.family_name,
    'email-address': event.user.email
  };

  const data = {
    data: {
      attributes: attributes
    }
  };

  await axios.patch(url, data, options);
};
`;

async function createPersonaActionsAndBind(domain: string, accessToken: string, personaApiKey: string) {
  const inquiryLookupId = await createAction(
    domain, accessToken, 'Persona Inquiry Lookup', PERSONA_INQUIRY_LOOKUP_CODE,
    [
      { name: 'PERSONA_API_KEY', value: personaApiKey },
      { name: 'PERSONA_DOMAIN', value: PERSONA_DOMAIN },
      { name: 'PERSONA_INQUIRY_TEMPLATE_ID', value: PERSONA_INQUIRY_TEMPLATE_ID },
    ],
  );

  const accountSyncId = await createAction(
    domain, accessToken, 'Persona Account Sync', PERSONA_ACCOUNT_SYNC_CODE,
    [
      { name: 'PERSONA_API_KEY', value: personaApiKey },
      { name: 'PERSONA_DOMAIN', value: PERSONA_DOMAIN },
    ],
  );

  const bindRes = await fetch(`https://${domain}/api/v2/actions/triggers/post-login/bindings`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      bindings: [
        { ref: { type: 'action_id', value: inquiryLookupId }, display_name: 'Persona Inquiry Lookup' },
        { ref: { type: 'action_id', value: accountSyncId },   display_name: 'Persona Account Sync' },
      ],
    }),
  });
  if (!bindRes.ok) {
    throw new Error(`Post-login trigger binding failed ${bindRes.status}: ${await bindRes.text()}`);
  }
}

const PASSKEY_OTP_CONNECTION_OPTIONS = {
  enabled_database_customization: false,
  brute_force_protection:         true,
  import_mode:                   false,
  disable_signup:                false,
  strategy_version:               2,

  password_policy: 'fair',
  password_complexity_options: { min_length: 15 },
  password_history:   { enable: false, size: 5 },
  password_dictionary: { enable: false },

  mfa: { active: true, return_enroll_settings: true },

  passkey_options: {
    challenge_ui:                   'both',
    local_enrollment_enabled:       true,
    progressive_enrollment_enabled: true,
  },

  // email_otp omitted: requires a tenant-level Early Access feature not
  // enabled on freshly-created tenants ("OTP authentication methods feature
  // is not supported for this connection"). Passkey + password only for now.
  authentication_methods: {
    passkey:  { enabled: true },
    password: { enabled: true, api_behavior: 'required', signup_behavior: 'allow' },
  },

  attributes: {
    email: {
      identifier: { active: true },
      profile_required:    true,
      unique:               true,
      verification_method: 'link',
      signup: {
        status: 'required',
        verification: { active: true },
      },
    },
  },
};

async function findConnectionByName(domain: string, accessToken: string, name: string): Promise<string | undefined> {
  const res = await fetch(`https://${domain}/api/v2/connections?name=${encodeURIComponent(name)}&strategy=auth0`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`List connections failed ${res.status}: ${await res.text()}`);
  }
  const conns = await res.json() as Array<{ id: string }>;
  return conns[0]?.id;
}

async function createPasskeyOtpConnection(domain: string, accessToken: string): Promise<string> {
  // Idempotent: a prior partial run may have already created this connection.
  const existingId = await findConnectionByName(domain, accessToken, PASSKEY_OTP_CONNECTION_NAME);
  if (existingId) return existingId;

  const body = JSON.stringify({
    name:     PASSKEY_OTP_CONNECTION_NAME,
    strategy: 'auth0',
    options:  PASSKEY_OTP_CONNECTION_OPTIONS,
  });

  const maxAttempts = 3;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const res = await fetch(`https://${domain}/api/v2/connections`, {
      method: 'POST',
      headers: mgmtHeaders(accessToken),
      body,
    });
    if (res.ok) {
      const created = await res.json() as { id: string };
      return created.id;
    }
    if (res.status === 409 && attempt < maxAttempts) {
      await new Promise(r => setTimeout(r, 3000));
      continue;
    }
    throw new Error(`Create connection failed ${res.status}: ${await res.text()}`);
  }
  throw new Error('Create connection failed: exhausted retries');
}

const LOG_STREAM_NAME = 'EventBridge - Auth Events';

async function createLogStream(domain: string, accessToken: string) {
  // Auth0 allows duplicate-named log streams, so guard against piling up
  // duplicates on retry by checking for an existing one first.
  const existingRes = await fetch(`https://${domain}/api/v2/log-streams`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!existingRes.ok) {
    throw new Error(`List log streams failed ${existingRes.status}: ${await existingRes.text()}`);
  }
  const existing = await existingRes.json() as Array<{ name: string }>;
  if (existing.some(s => s.name === LOG_STREAM_NAME)) return;

  const res = await fetch(`https://${domain}/api/v2/log-streams`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      name: LOG_STREAM_NAME,
      type: 'eventbridge',
      sink: {
        awsAccountId: EVENTBRIDGE_AWS_ACCOUNT_ID,
        awsRegion:    EVENTBRIDGE_AWS_REGION,
      },
      filters: [
        { type: 'category', name: 'auth.login.success' },
        { type: 'category', name: 'auth.login.fail' },
        { type: 'category', name: 'auth.signup.success' },
        { type: 'category', name: 'auth.signup.fail' },
        { type: 'category', name: 'auth.silent_auth.success' },
        { type: 'category', name: 'auth.silent_auth.fail' },
      ],
    }),
  });
  if (!res.ok) {
    throw new Error(`Create log stream failed ${res.status}: ${await res.text()}`);
  }
}

// Auth0 names the partner event source after the tenant's friendly name with a
// generated UUID suffix: aws.partner/auth0.com/<tenant-name>-<uuid>/auth0.logs.
// Strip the trailing "-<uuid>" (36-char uuid + 1 separator hyphen = 37 chars) to
// recover the tenant slug — the same derivation the transform Lambda uses.
function sourceSlug(sourceName: string): string {
  const segment = sourceName.split('/')[2] ?? '';
  return segment.length > 37 ? segment.slice(0, segment.length - 37) : segment;
}

async function findPendingEventSource(candidates: string[]): Promise<string | null> {
  const wanted = new Set(candidates.filter(Boolean));
  const maxAttempts = 6;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const res = await eventBridgeClient.send(new ListEventSourcesCommand({}));
    const match = (res.EventSources ?? []).find((s) =>
      s.State === 'PENDING' &&
      typeof s.Name === 'string' &&
      s.Name.startsWith(PARTNER_EVENT_SOURCE_PREFIX) &&
      s.Name.endsWith(PARTNER_EVENT_SOURCE_SUFFIX) &&
      wanted.has(sourceSlug(s.Name)),
    );
    if (match?.Name) return match.Name;
    // The partner event source may lag the log-stream creation; retry briefly.
    if (attempt < maxAttempts) await new Promise((r) => setTimeout(r, 3000));
  }
  return null;
}

// As part of tenant configuration we must do the AWS-side wiring that Auth0's
// log stream cannot: associate the pending partner event source with an event
// bus ("service bus") and attach a rule routing its events to the analytics
// Firehose. Auth0 does not replay events, so anything before this runs is lost
// to the lake.
async function wireEventBridgeBus(tenantName?: string, domain?: string) {
  const candidates = [tenantName, domain?.split('.')[0]].filter((v): v is string => !!v);
  if (candidates.length === 0) {
    console.warn('Event bus wiring skipped: no tenant name or domain available');
    return;
  }

  const sourceName = await findPendingEventSource(candidates);
  if (!sourceName) {
    console.warn(`No pending partner event source for ${candidates.join(' / ')}; skipping bus association`);
    return;
  }

  // The event bus name must equal the event source name. Re-creating is a no-op.
  let busArn = `arn:aws:events:${EVENTBRIDGE_AWS_REGION}:${EVENTBRIDGE_AWS_ACCOUNT_ID}:event-bus/${sourceName}`;
  try {
    const created = await eventBridgeClient.send(new CreateEventBusCommand({
      Name: sourceName,
      EventSourceName: sourceName,
    }));
    if (created.EventBusArn) busArn = created.EventBusArn;
  } catch (err) {
    if ((err as Error).name !== 'ResourceAlreadyExistsException') throw err;
  }

  const ruleName = `Auth0Analytics-${candidates[0]}`;
  await eventBridgeClient.send(new PutRuleCommand({
    Name: ruleName,
    EventBusName: busArn,
    EventPattern: JSON.stringify({ source: [{ prefix: 'aws.partner/auth0.com' }] }),
    State: 'ENABLED',
  }));
  await eventBridgeClient.send(new PutTargetsCommand({
    Rule: ruleName,
    EventBusName: busArn,
    Targets: [{
      Id: 'FirehoseDelivery',
      Arn: DELIVERY_STREAM_ARN,
      RoleArn: EB_FIREHOSE_ROLE_ARN,
    }],
  }));
  console.log(`Wired event bus for ${candidates[0]}: ${busArn}`);
}

async function updatePromptSettings(domain: string, accessToken: string) {
  const res = await fetch(`https://${domain}/api/v2/prompts`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      universal_login_experience: 'new',
      identifier_first:           true,
    }),
  });
  if (!res.ok) {
    throw new Error(`Update prompt settings failed ${res.status}: ${await res.text()}`);
  }
}

async function createPortal(domain: string, accessToken: string, passkeyConnectionId: string) {
  // Backing Regular Web App client for the portal
  const clientRes = await fetch(`https://${domain}/api/v2/clients`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      name:     PORTAL_APP_NAME,
      app_type: 'regular_web',
      callbacks:            [`https://${domain}/portals/auth/callback`],
      allowed_logout_urls:  [`https://${domain}/portals/`],
      token_endpoint_auth_method: 'client_secret_post',
    }),
  });
  if (!clientRes.ok) {
    throw new Error(`Create portal client failed ${clientRes.status}: ${await clientRes.text()}`);
  }
  const client = await clientRes.json() as { client_id: string; client_secret?: string };

  let portalClientSecret = client.client_secret;
  if (!portalClientSecret) {
    const credsRes = await fetch(`https://${domain}/api/v2/clients/${client.client_id}/credentials`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!credsRes.ok) {
      throw new Error(`Read portal client credentials failed ${credsRes.status}: ${await credsRes.text()}`);
    }
    const creds = await credsRes.json() as Array<{ client_secret?: string }>;
    portalClientSecret = creds[0]?.client_secret;
  }
  if (!portalClientSecret) {
    throw new Error('Portal client secret unavailable after creation');
  }

  // Portal shell
  const portalRes = await fetch(`https://${domain}/api/v2/portals`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      name: PORTAL_NAME,
      slug: PORTAL_SLUG,
      client: {
        client_id:     client.client_id,
        client_secret: portalClientSecret,
        token_endpoint_auth_method: 'client_secret_post',
      },
    }),
  });
  if (!portalRes.ok) {
    throw new Error(`Create portal failed ${portalRes.status}: ${await portalRes.text()}`);
  }
  const portal = await portalRes.json() as { id: string };

  // Blank page
  const pageRes = await fetch(`https://${domain}/api/v2/portals/${portal.id}`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      pages: {
        default:  'blank',
        standard: [{ slug: 'blank', title: 'Blank' }],
      },
    }),
  });
  if (!pageRes.ok) {
    throw new Error(`Create portal page failed ${pageRes.status}: ${await pageRes.text()}`);
  }

  // Enable the passkey/OTP connection for the portal client
  const enableConnRes = await fetch(`https://${domain}/api/v2/connections/${passkeyConnectionId}/clients`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({ enabled_clients: [client.client_id] }),
  });
  if (!enableConnRes.ok) {
    throw new Error(`Enable passkey connection for portal client failed ${enableConnRes.status}: ${await enableConnRes.text()}`);
  }

  // Disable the tenant's default DB connection for the portal client only — looked up by name,
  // never hardcoded, since each fresh tenant gets a different connection ID.
  const defaultConnRes = await fetch(
    `https://${domain}/api/v2/connections?name=Username-Password-Authentication&strategy=auth0`,
    { headers: { Authorization: `Bearer ${accessToken}` } },
  );
  if (!defaultConnRes.ok) {
    throw new Error(`Lookup default connection failed ${defaultConnRes.status}: ${await defaultConnRes.text()}`);
  }
  const defaultConns = await defaultConnRes.json() as Array<{ id: string }>;
  const defaultConnId = defaultConns[0]?.id;
  if (defaultConnId) {
    const disableRes = await fetch(`https://${domain}/api/v2/clients/${client.client_id}/connections/${defaultConnId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!disableRes.ok && disableRes.status !== 404) {
      throw new Error(`Disable default connection for portal client failed ${disableRes.status}: ${await disableRes.text()}`);
    }
  }
}

// ── Third-party MCP + enterprise federation setup ─────────────────────────

// Enable CIMD (and the MCP-recommended resource-parameter compatibility profile)
// so the Authorization Server advertises CIMD support and honours RFC 8707.
async function enableCimdSupport(domain: string, accessToken: string): Promise<void> {
  const res = await fetch(`https://${domain}/api/v2/tenants/settings`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      client_id_metadata_document_supported: true,
      resource_parameter_profile:            'compatibility',
    }),
  });
  if (!res.ok) {
    throw new Error(`Enable CIMD support failed ${res.status}: ${await res.text()}`);
  }
}

// Register (idempotent upsert) a single third-party MCP client by importing its CIMD URL.
// Returns the client_id Auth0 assigned to the CIMD client.
async function registerCimdClient(domain: string, accessToken: string, cimdUrl: string): Promise<string> {
  const res = await fetch(`https://${domain}/api/v2/clients/cimd/register`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({ external_client_id: cimdUrl }),
  });
  if (!res.ok) {
    throw new Error(`Register CIMD client (${cimdUrl}) failed ${res.status}: ${await res.text()}`);
  }
  const body = await res.json() as { client_id: string };
  if (!body.client_id) {
    throw new Error(`Register CIMD client (${cimdUrl}) returned no client_id`);
  }
  return body.client_id;
}

// Register the CIMD clients chosen by the user during provisioning.
// Falls back to Claude if the agent slug is unknown or not provided.
// All other CIMD URLs are available for on-demand registration via MCP tools.
async function registerSelectedCimdClients(
  domain: string, accessToken: string, agentSlug: string | undefined,
): Promise<string[]> {
  const slug = (agentSlug ?? 'claude').toLowerCase();
  const selected = AGENT_CIMD_MAP[slug];
  const urls = selected
    ? (slug === 'claude' ? [selected, CLAUDE_WEB_CIMD_URL] : [selected])
    : [CLAUDE_CIMD_URL, CLAUDE_WEB_CIMD_URL];
  const clientIds: string[] = [];
  for (const cimdUrl of urls) {
    if (clientIds.length) await sleep(1000);
    console.log(`Registering CIMD client for agent "${slug}": ${cimdUrl}`);
    clientIds.push(await withRetry(() => registerCimdClient(domain, accessToken, cimdUrl)));
  }
  return clientIds;
}

// Create (or reconcile) the resource server representing this tenant's MCP
// service, with per-app authorization required for user-delegated access.
async function ensureMcpResourceServer(domain: string, accessToken: string, identifier: string): Promise<void> {
  const listRes = await fetch(`https://${domain}/api/v2/resource-servers`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!listRes.ok) {
    throw new Error(`List resource servers failed ${listRes.status}: ${await listRes.text()}`);
  }
  const servers = await listRes.json() as Array<{ id: string; identifier: string }>;
  let id = servers.find(s => s.identifier === identifier)?.id;

  if (!id) {
    const createRes = await fetch(`https://${domain}/api/v2/resource-servers`, {
      method: 'POST',
      headers: mgmtHeaders(accessToken),
      body: JSON.stringify({
        name:       MCP_RESOURCE_SERVER_NAME,
        identifier,
        scopes:     MCP_SCOPES,
      }),
    });
    if (!createRes.ok) {
      throw new Error(`Create resource server failed ${createRes.status}: ${await createRes.text()}`);
    }
    id = (await createRes.json() as { id: string }).id;
  }

  // Always reconcile scopes + the per-app authorization requirement (applied
  // separately from create so we don't depend on its request schema).
  const patchRes = await fetch(`https://${domain}/api/v2/resource-servers/${id}`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({
      scopes: MCP_SCOPES,
      subject_type_authorization: {
        user:   { policy: 'require_client_grant' },
        client: { policy: 'require_client_grant' },
      },
    }),
  });
  if (!patchRes.ok) {
    throw new Error(`Update resource server failed ${patchRes.status}: ${await patchRes.text()}`);
  }
}

// Grant one CIMD client access to the MCP resource server with the MCP scopes.
async function ensureCimdClientGrant(
  domain: string, accessToken: string, clientId: string, audience: string,
): Promise<void> {
  const scope = MCP_SCOPES.map(s => s.value);
  const listRes = await fetch(
    `https://${domain}/api/v2/client-grants?client_id=${encodeURIComponent(clientId)}&audience=${encodeURIComponent(audience)}`,
    { headers: { Authorization: `Bearer ${accessToken}` } },
  );
  if (!listRes.ok) {
    throw new Error(`List client grants failed ${listRes.status}: ${await listRes.text()}`);
  }
  const grants = await listRes.json() as Array<{ id: string; subject_type?: string }>;
  const targetGrant = grants.find(g => g.subject_type === 'user') || grants[0];
  if (targetGrant) {
    const patchRes = await fetch(`https://${domain}/api/v2/client-grants/${targetGrant.id}`, {
      method: 'PATCH',
      headers: mgmtHeaders(accessToken),
      body: JSON.stringify({ scope, subject_type: 'user' }),
    });
    if (!patchRes.ok) {
      throw new Error(`Update client grant failed ${patchRes.status}: ${await patchRes.text()}`);
    }
    return;
  }

  const createRes = await fetch(`https://${domain}/api/v2/client-grants`, {
    method: 'POST',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({ client_id: clientId, audience, scope, subject_type: 'user' }),
  });
  if (!createRes.ok) {
    throw new Error(`Create client grant failed ${createRes.status}: ${await createRes.text()}`);
  }
}

// Grant a single CIMD client access to the MCP resource server with retry on 429.
async function ensureSelectedCimdClientGrant(
  domain: string, accessToken: string, clientId: string, audience: string,
): Promise<void> {
  await withRetry(() => ensureCimdClientGrant(domain, accessToken, clientId, audience));
}

// Promote the tenant's database connections to domain level. Third-party
// (CIMD/strict) applications can only authenticate through domain-level
// connections, so the default database connection must be promoted alongside
// the enterprise OIDC connection.
async function promoteDatabaseConnectionsToDomain(domain: string, accessToken: string): Promise<void> {
  const res = await fetch(`https://${domain}/api/v2/connections?strategy=auth0`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) {
    throw new Error(`List database connections failed ${res.status}: ${await res.text()}`);
  }
  const conns = await res.json() as Array<{ id: string; name: string; is_domain_connection?: boolean }>;
  for (const conn of conns) {
    if (conn.is_domain_connection) continue;
    const patch = await fetch(`https://${domain}/api/v2/connections/${conn.id}`, {
      method: 'PATCH',
      headers: mgmtHeaders(accessToken),
      body: JSON.stringify({ is_domain_connection: true }),
    });
    if (!patch.ok) {
      throw new Error(`Promote connection "${conn.name}" to domain level failed ${patch.status}: ${await patch.text()}`);
    }
  }
}

interface SesSmtpConfig { host: string; port: number; user: string; pass: string; from: string; region?: string; }
let _sesSmtp: SesSmtpConfig | null | undefined;
async function getSesSmtpConfig(): Promise<SesSmtpConfig | null> {
  if (_sesSmtp !== undefined) return _sesSmtp;
  if (!SES_SMTP_SSM_NAME) { _sesSmtp = null; return null; }
  const ssm = new SSMClient({ region });
  const resp = await ssm.send(new GetParameterCommand({ Name: SES_SMTP_SSM_NAME, WithDecryption: true }));
  _sesSmtp = JSON.parse(resp.Parameter?.Value ?? '{}') as SesSmtpConfig;
  return _sesSmtp;
}

async function ensureSesEmailProvider(domain: string, accessToken: string): Promise<void> {
  const cfg = await getSesSmtpConfig();
  if (!cfg || !cfg.user || !cfg.pass) {
    console.warn('SES email provider skipped: SES_SMTP_SSM_NAME not configured or incomplete');
    return;
  }
  const payload = {
    name: 'smtp',
    enabled: true,
    default_from_address: cfg.from || 'noreply@dvlysolutions.com',
    credentials: { smtp_host: cfg.host, smtp_port: cfg.port || 587, smtp_user: cfg.user, smtp_pass: cfg.pass },
  };
  const createRes = await fetch(`https://${domain}/api/v2/emails/provider`, {
    method: 'POST', headers: mgmtHeaders(accessToken), body: JSON.stringify(payload),
  });
  if (createRes.ok) { console.log('SES email provider created'); return; }
  const createText = await createRes.text();
  if (createRes.status === 409 || /already exists|configured/i.test(createText)) {
    const patchRes = await fetch(`https://${domain}/api/v2/emails/provider`, {
      method: 'PATCH', headers: mgmtHeaders(accessToken), body: JSON.stringify(payload),
    });
    if (!patchRes.ok) throw new Error(`Patch email provider failed ${patchRes.status}: ${await patchRes.text()}`);
    console.log('SES email provider updated');
    return;
  }
  throw new Error(`Create email provider failed ${createRes.status}: ${createText}`);
}

const CONSUMER_EMAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'yahoo.co.uk', 'outlook.com', 'hotmail.com',
  'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com', 'proton.me',
  'protonmail.com', 'protonmail.ch', 'mail.com', 'gmx.com', 'zoho.com',
]);
const MULTIPART_PUBLIC_SUFFIXES = [
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'sch.uk', 'com.au', 'net.au', 'org.au', 'edu.au',
  'co.nz', 'net.nz', 'org.nz', 'com.br', 'com.cn', 'com.hk', 'com.mx', 'com.sg', 'com.tr',
  'co.in', 'co.jp', 'co.kr', 'co.za', 'com.tw', 'com.ar', 'com.pe', 'com.co', 'com.uy',
];

function normalizeHostname(value?: string): string | null {
  const host = String(value || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}

function deriveApexFromHostname(value?: string): string | null {
  const host = normalizeHostname(value);
  if (!host) return null;
  const labels = host.split('.');
  for (const suffix of MULTIPART_PUBLIC_SUFFIXES) {
    const suffixLabels = suffix.split('.');
    if (host.endsWith(`.${suffix}`) && labels.length > suffixLabels.length) {
      return labels.slice(-(suffixLabels.length + 1)).join('.');
    }
  }
  if (labels.length >= 2) return labels.slice(-2).join('.');
  return null;
}

function deriveApexDomain(email?: string): string | null {
  const raw = String(email || '').trim().toLowerCase();
  const at = raw.lastIndexOf('@');
  if (at < 1 || at === raw.length - 1) return null;
  const host = raw.slice(at + 1).replace(/\.$/, '');
  if (!normalizeHostname(host) || CONSUMER_EMAIL_DOMAINS.has(host)) return null;
  return deriveApexFromHostname(host);
}

interface CustomDomainVerificationMethod {
  name?: string;
  record?: string;
  domain?: string;
}

interface CustomDomainInfo {
  custom_domain: string;
  apex_domain: string;
  relying_party_identifier: string;
  custom_domain_id?: string;
  custom_domain_status?: string;
  verification_status?: string;
  cname_name?: string;
  cname_value?: string;
  verification_methods?: CustomDomainVerificationMethod[];
}

async function listCustomDomains(domain: string, accessToken: string): Promise<Array<Record<string, any>>> {
  const res = await fetch(`https://${domain}/api/v2/custom-domains`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!res.ok) throw new Error(`List custom domains failed ${res.status}: ${await res.text()}`);
  const body = await res.json().catch(() => null) as any;
  if (Array.isArray(body)) return body;
  if (Array.isArray(body?.custom_domains)) return body.custom_domains;
  return [];
}

function parseCustomDomain(raw: Record<string, any> | undefined, apexDomain: string): CustomDomainInfo {
  const customDomain = String(raw?.domain || `auth.${apexDomain}`);
  const methods: CustomDomainVerificationMethod[] = Array.isArray(raw?.verification?.methods)
    ? raw.verification.methods.map((m: any) => ({
        name: m?.name ? String(m.name) : undefined,
        record: m?.record ? String(m.record) : undefined,
        domain: m?.domain ? String(m.domain) : undefined,
      }))
    : [];
  const cname = methods.find((m) => String(m.name || '').toLowerCase() === 'cname');
  return {
    custom_domain: customDomain,
    apex_domain: apexDomain,
    relying_party_identifier: String(raw?.relying_party_identifier || apexDomain),
    custom_domain_id: raw?.custom_domain_id ? String(raw.custom_domain_id) : undefined,
    custom_domain_status: raw?.status ? String(raw.status) : undefined,
    verification_status: raw?.verification?.status ? String(raw.verification.status) : undefined,
    cname_name: cname?.domain || customDomain,
    cname_value: cname?.record || (raw?.origin_domain_name ? String(raw.origin_domain_name) : undefined),
    verification_methods: methods,
  };
}

async function ensureCustomDomain(
  domain: string, accessToken: string, apexDomain: string, requestedHostname?: string,
): Promise<CustomDomainInfo> {
  const customDomain = normalizeHostname(requestedHostname) || `auth.${apexDomain}`;
  const payload = {
    domain: customDomain,
    type: 'auth0_managed_certs',
    tls_policy: 'recommended',
    relying_party_identifier: apexDomain,
  };
  const existingList = await listCustomDomains(domain, accessToken);
  let found = existingList.find((d) => String(d.domain || '').toLowerCase() === customDomain.toLowerCase());
  let created = false;

  if (!found) {
    const createRes = await fetch(`https://${domain}/api/v2/custom-domains`, {
      method: 'POST', headers: mgmtHeaders(accessToken), body: JSON.stringify(payload),
    });
    if (createRes.ok) {
      found = await createRes.json() as Record<string, any>;
      created = true;
    } else {
      const text = await createRes.text();
      if (createRes.status !== 409) throw new Error(`Create custom domain failed ${createRes.status}: ${text}`);
      const refreshed = await listCustomDomains(domain, accessToken);
      found = refreshed.find((d) => String(d.domain || '').toLowerCase() === customDomain.toLowerCase());
      if (!found) throw new Error(`Create custom domain failed ${createRes.status}: ${text}`);
    }
  }

  let raw = found;
  const id = raw?.custom_domain_id ? String(raw.custom_domain_id) : undefined;
  if (id && String(raw?.relying_party_identifier || '') !== apexDomain) {
    const patchRes = await fetch(`https://${domain}/api/v2/custom-domains/${encodeURIComponent(id)}`, {
      method: 'PATCH', headers: mgmtHeaders(accessToken),
      body: JSON.stringify({ relying_party_identifier: apexDomain }),
    });
    if (!patchRes.ok) throw new Error(`Update custom domain RP ID failed ${patchRes.status}: ${await patchRes.text()}`);
    raw = { ...raw, relying_party_identifier: apexDomain };
  }

  if (id) {
    const getRes = await fetch(`https://${domain}/api/v2/custom-domains/${encodeURIComponent(id)}`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (getRes.ok) raw = await getRes.json() as Record<string, any>;
  }

  const info = parseCustomDomain(raw, apexDomain);
  console.log(`Custom domain ${created ? 'created' : 'reused'}: ${info.custom_domain} rpId=${apexDomain} status=${info.custom_domain_status || 'unknown'}`);
  return info;
}

async function storeCustomDomainInfo(
  tenantId: string, info?: CustomDomainInfo, error?: string,
) {
  const attrNames: Record<string, string> = {
    '#customDomain': 'custom_domain',
    '#customDomainAppUrl': 'custom_domain_app_url',
    '#customDomainRpId': 'custom_domain_rp_id',
    '#customDomainApex': 'custom_domain_apex',
    '#customDomainId': 'custom_domain_id',
    '#customDomainStatus': 'custom_domain_status',
    '#customDomainVerificationStatus': 'custom_domain_verification_status',
    '#customDomainCnameName': 'custom_domain_cname_name',
    '#customDomainCnameValue': 'custom_domain_cname_value',
    '#customDomainMethods': 'custom_domain_verification_methods',
    '#customDomainError': 'custom_domain_error',
  };
  const names: Record<string, string> = {};
  const values: Record<string, { S: string }> = {};
  const setParts: string[] = [];
  const removeParts: string[] = [];
  const useName = (k: string) => { names[k] = attrNames[k]; };

  if (info) {
    useName('#customDomain'); values[':customDomain'] = { S: info.custom_domain };
    useName('#customDomainAppUrl'); values[':customDomainAppUrl'] = { S: `https://${info.custom_domain}` };
    useName('#customDomainRpId'); values[':customDomainRpId'] = { S: info.relying_party_identifier };
    useName('#customDomainApex'); values[':customDomainApex'] = { S: info.apex_domain };
    setParts.push(
      '#customDomain = :customDomain',
      '#customDomainAppUrl = :customDomainAppUrl',
      '#customDomainRpId = :customDomainRpId',
      '#customDomainApex = :customDomainApex',
    );
    const optional: Array<[string, string, string | undefined]> = [
      [':customDomainId', '#customDomainId', info.custom_domain_id],
      [':customDomainStatus', '#customDomainStatus', info.custom_domain_status],
      [':customDomainVerificationStatus', '#customDomainVerificationStatus', info.verification_status],
      [':customDomainCnameName', '#customDomainCnameName', info.cname_name],
      [':customDomainCnameValue', '#customDomainCnameValue', info.cname_value],
      [':customDomainMethods', '#customDomainMethods', JSON.stringify(info.verification_methods || [])],
    ];
    for (const [valueKey, nameKey, value] of optional) {
      useName(nameKey);
      if (value) {
        values[valueKey] = { S: value };
        setParts.push(`${nameKey} = ${valueKey}`);
      } else {
        removeParts.push(nameKey);
      }
    }
    useName('#customDomainError');
    removeParts.push('#customDomainError');
  } else {
    useName('#customDomainError');
    setParts.push('#customDomainError = :customDomainError');
    values[':customDomainError'] = { S: error || 'Custom domain setup failed' };
  }

  let updateExpr = `SET ${setParts.join(', ')}`;
  if (removeParts.length) updateExpr += ` REMOVE ${removeParts.join(', ')}`;
  await dynamoClient.send(new UpdateItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
    UpdateExpression: updateExpr,
    ExpressionAttributeNames: names,
    ExpressionAttributeValues: values,
  }));
}

async function getCiamOidcClientSecret(): Promise<string> {
  await initOci();
  return ociSecrets.getSecretByOcid(CIAM_OIDC_CLIENT_SECRET_OCID);
}

// Create (or reuse) the enterprise OIDC connector to ciam and promote it to the
// domain level so third-party (CIMD) applications can authenticate through it.
// When the tenant owner's email domain is known (e.g. "demo-connect.us") it is
// set as a domain alias so Home Realm Discovery routes those users straight to
// the ciam IdP instead of showing every connection.
async function ensureCiamEnterpriseConnection(
  domain: string, accessToken: string, clientId: string, clientSecret: string,
  emailDomain?: string,
): Promise<string> {
  const listRes = await fetch(
    `https://${domain}/api/v2/connections?name=${encodeURIComponent(CIAM_OIDC_CONNECTION_NAME)}&strategy=oidc`,
    { headers: { Authorization: `Bearer ${accessToken}` } },
  );
  if (!listRes.ok) {
    throw new Error(`List connections failed ${listRes.status}: ${await listRes.text()}`);
  }
  const conns = await listRes.json() as Array<{ id: string }>;
  let id = conns[0]?.id;

  // Full desired options — re-asserted on both create and update. Auth0
  // normalises/drops discovery_url & scopes on a partial options PATCH, so we
  // always send the complete set to stay idempotent.
  const options: Record<string, unknown> = {
    type:          'back_channel',
    discovery_url: CIAM_OIDC_DISCOVERY_URL,
    client_id:     clientId,
    client_secret: clientSecret,
    scopes:        'openid profile email',
    ...(emailDomain ? { domain_aliases: [emailDomain] } : {}),
  };

  if (!id) {
    const createRes = await fetch(`https://${domain}/api/v2/connections`, {
      method: 'POST',
      headers: mgmtHeaders(accessToken),
      body: JSON.stringify({
        name:     CIAM_OIDC_CONNECTION_NAME,
        strategy: 'oidc',
        options,
      }),
    });
    if (!createRes.ok) {
      throw new Error(`Create enterprise OIDC connection failed ${createRes.status}: ${await createRes.text()}`);
    }
    id = (await createRes.json() as { id: string }).id;
  } else {
    // Existing connector — ensure the desired options (incl. HRD domain alias)
    // are applied without waiting for a fresh tenant.
    const optionsRes = await fetch(`https://${domain}/api/v2/connections/${id}`, {
      method: 'PATCH',
      headers: mgmtHeaders(accessToken),
      body: JSON.stringify({ options }),
    });
    if (!optionsRes.ok) {
      throw new Error(`Update enterprise OIDC connection failed ${optionsRes.status}: ${await optionsRes.text()}`);
    }
  }

  // Promote to domain level. This is what makes the connection usable by
  // third-party (CIMD/strict) applications — dynamic clients cannot be mapped
  // to connections individually.
  const promoteRes = await fetch(`https://${domain}/api/v2/connections/${id}`, {
    method: 'PATCH',
    headers: mgmtHeaders(accessToken),
    body: JSON.stringify({ is_domain_connection: true }),
  });
  if (!promoteRes.ok) {
    throw new Error(`Promote connection to domain level failed ${promoteRes.status}: ${await promoteRes.text()}`);
  }
  return id;
}

async function markTenantStatus(
  tenantId: string, status: 'ready' | 'failed', error?: string, warning?: string,
) {
  const names: Record<string, string> = { '#status': 'status' };
  const values: Record<string, { S: string }> = {
    ':status':       { S: status },
    ':configuredAt': { S: new Date().toISOString() },
  };
  const setParts = ['#status = :status', 'configured_at = :configuredAt'];
  const removeParts: string[] = [];

  if (error) {
    names['#error'] = 'error';
    values[':error'] = { S: error };
    setParts.push('#error = :error');
  } else {
    names['#error'] = 'error';
    removeParts.push('#error');
  }
  if (warning) {
    names['#warning'] = 'warning';
    values[':warning'] = { S: warning };
    setParts.push('#warning = :warning');
  } else {
    names['#warning'] = 'warning';
    removeParts.push('#warning');
  }

  let updateExpr = `SET ${setParts.join(', ')}`;
  if (removeParts.length) updateExpr += ` REMOVE ${removeParts.join(', ')}`;

  await dynamoClient.send(new UpdateItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
    UpdateExpression: updateExpr,
    ExpressionAttributeNames: names,
    ExpressionAttributeValues: values,
  }));
}

export const handler = async (event: { detail: EventBridgeDetail }) => {
  const {
    tenant_id: tenantId,
    domain,
    enable_idv: enableIdv = false,
    agent: agentSlug,
    custom_domain_hostname: requestedCustomDomainHostname,
    custom_domain_skipped: customDomainSkipped = false,
  } = event.detail;
  console.log(`Configuring tenant ${tenantId} (${domain}) agent=${agentSlug ?? 'claude(default)'} idv=${enableIdv}`);

  try {
    const mc = await getManagementClient(tenantId);
    const accessToken = await getAccessToken(mc.domain, mc.client_id, mc.client_secret);
    let emailWarning: string | undefined;
    let customDomainWarning: string | undefined;

    // ── Group 1: core login UX ────────────────────────────────────────────
    // Must run before createPasskeyOtpConnection — Auth0 rejects email-OTP
    // verification on a connection unless Identifier First is already enabled.
    await updatePromptSettings(mc.domain, accessToken);
    await sleep(500);
    const passkeyConnectionId = await createPasskeyOtpConnection(mc.domain, accessToken);
    await sleep(500);
    await createLogStream(mc.domain, accessToken);
    await sleep(500);
    // Configure tenant email provider (SES SMTP) for Auth0 emails.
    try {
      await withRetry(() => ensureSesEmailProvider(mc.domain, accessToken));
    } catch (emailErr) {
      const msg = (emailErr as Error).message;
      console.error('SES email provider setup failed (non-fatal):', msg);
      emailWarning = `SES email provider setup failed: ${msg}`;
    }

    const requestedHostname = normalizeHostname(requestedCustomDomainHostname) || undefined;
    const apexDomain = customDomainSkipped
      ? undefined
      : requestedHostname
        ? deriveApexFromHostname(requestedHostname)
        : deriveApexDomain(mc.created_by_email);
    if (apexDomain) {
      try {
        const customDomainInfo = await withRetry(() => ensureCustomDomain(mc.domain, accessToken, apexDomain, requestedHostname));
        await storeCustomDomainInfo(tenantId, customDomainInfo);
        if (customDomainInfo.custom_domain_status === 'pending_verification') {
          customDomainWarning = `Custom domain ${customDomainInfo.custom_domain} DNS verification is pending`;
        }
      } catch (customDomainErr) {
        const msg = (customDomainErr as Error).message;
        console.error('Custom domain setup failed (non-fatal):', msg);
        customDomainWarning = `Custom domain setup failed: ${msg}`;
        await storeCustomDomainInfo(tenantId, undefined, msg);
      }
    } else if (!customDomainSkipped) {
      customDomainWarning = 'Custom domain skipped: owner email does not contain a usable business apex domain';
      await storeCustomDomainInfo(tenantId, undefined, customDomainWarning);
    }

    // ── Group 2: IDV / Persona identity-verification actions ─────────────
    // Only provisioned when the customer explicitly opted in to IDV (enable_idv=true).
    // Each verification incurs a per-verification fee per the rate card in the MSA.
    if (enableIdv) {
      await sleep(1000);
      const personaApiKey = await getPersonaApiKey();
      await createPersonaActionsAndBind(mc.domain, accessToken, personaApiKey);
      console.log('IDV actions bound');
    }

    // ── Group 3: MCP / CIMD setup ─────────────────────────────────────────
    // Enable CIMD tenant settings, promote connections, register selected CIMD
    // clients (sequentially, 1 s apart), create the MCP resource server, and
    // grant each client — all with retry-on-429 and inter-call pacing.
    if (!MCP_RESOURCE_BASE_URL) {
      throw new Error('MCP_RESOURCE_BASE_URL is not configured');
    }
    const mcpResourceIdentifier = `${MCP_RESOURCE_BASE_URL}/mcp/${tenantId}`;

    await sleep(1000);
    await withRetry(() => enableCimdSupport(mc.domain, accessToken));
    await sleep(500);
    // Domain-level connections are a prerequisite for third-party (CIMD) login.
    await withRetry(() => promoteDatabaseConnectionsToDomain(mc.domain, accessToken));
    await sleep(1000);

    // Sequential registration — 1 s between each to avoid 429 bursts.
    const cimdClientIds = await registerSelectedCimdClients(mc.domain, accessToken, agentSlug);
    await sleep(1000);

    await withRetry(() => ensureMcpResourceServer(mc.domain, accessToken, mcpResourceIdentifier));
    await sleep(500);

    // Grant the selected clients access to the MCP resource server.
    for (let i = 0; i < cimdClientIds.length; i++) {
      if (i) await sleep(500);
      await ensureSelectedCimdClientGrant(mc.domain, accessToken, cimdClientIds[i], mcpResourceIdentifier);
    }
    console.log(`MCP configured: agent=${agentSlug ?? 'claude(default)'} client_ids=${cimdClientIds.join(',')} resource=${mcpResourceIdentifier}`);

    let warning: string | undefined = [emailWarning, customDomainWarning].filter(Boolean).join('; ') || undefined;

    // ── Group 4: AWS-side EventBridge wiring (non-fatal) ─────────────────
    await sleep(500);
    try {
      await wireEventBridgeBus(mc.tenant_name, mc.domain);
    } catch (busErr) {
      const msg = (busErr as Error).message;
      console.error('Event bus wiring failed (non-fatal):', msg);
      const busWarning = `Event bus wiring failed: ${msg}`;
      warning = warning ? `${warning}; ${busWarning}` : busWarning;
    }

    // ── Universal Portal provisioning ─────────────────────────────────────
    // Commented out: the Portals API is not yet GA. Re-enable once Auth0
    // promotes it to general availability.
    //
    // try {
    //   await createPortal(mc.domain, accessToken, passkeyConnectionId);
    // } catch (portalErr) {
    //   const msg = (portalErr as Error).message;
    //   console.error('Portal configuration failed (non-fatal):', msg);
    //   warning = `Portal setup failed: ${msg}`;
    // }

    // ── Group 5: Enterprise OIDC connector (optional) ─────────────────────
    if (CIAM_OIDC_CLIENT_ID && CIAM_OIDC_CLIENT_SECRET_OCID) {
      await sleep(1000);
      try {
        const emailDomain = mc.created_by_email?.includes('@')
          ? mc.created_by_email.split('@')[1]?.toLowerCase()
          : undefined;
        const ciamClientSecret = await getCiamOidcClientSecret();
        await withRetry(() =>
          ensureCiamEnterpriseConnection(mc.domain, accessToken, CIAM_OIDC_CLIENT_ID, ciamClientSecret, emailDomain),
        );
      } catch (ciamErr) {
        const msg = (ciamErr as Error).message;
        console.error('Enterprise OIDC connector failed (non-fatal):', msg);
        warning = warning
          ? `${warning}; Enterprise OIDC connector failed: ${msg}`
          : `Enterprise OIDC connector failed: ${msg}`;
      }
    } else {
      console.warn('Enterprise OIDC connector skipped: CIAM_OIDC_CLIENT_ID / CIAM_OIDC_CLIENT_SECRET_OCID not configured');
    }

    await markTenantStatus(tenantId, 'ready', undefined, warning);
    console.log(`Tenant ${tenantId} configured successfully${warning ? ' (with warning)' : ''}`);
  } catch (err) {
    const message = (err as Error).message;
    console.error('Configuration error:', message);
    await markTenantStatus(tenantId, 'failed', message);
  }
};
