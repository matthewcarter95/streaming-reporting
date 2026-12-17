import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import { DynamoDBClient, GetItemCommand, UpdateItemCommand, DeleteItemCommand } from '@aws-sdk/client-dynamodb';

interface OciSecretsModule {
  configure(overrides: { privateKeyPem?: string }): void;
  getSecretByOcid(ocid: string): Promise<string>;
}
// eslint-disable-next-line @typescript-eslint/no-var-requires
const ociSecrets = require('dvly-oci-secrets') as OciSecretsModule;

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamo = new DynamoDBClient({ region });
const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';
const TENANT_MAP_TABLE = process.env.TENANT_MAP_TABLE ?? 'dvly-user-tenant-map';
const TEAMS_SLUG = process.env.TEAMS_SLUG!;
const TEAMS_BASE = `https://${TEAMS_SLUG}.teams.auth0.com`;
const TEAMS_API_KEY_SECRET_OCID = process.env.TEAMS_API_KEY_SECRET_OCID!;
const OCI_KEY_SSM_NAME = process.env.OCI_KEY_SSM_NAME!;

let cachedApiKey: string | null = null;
let ociReady: Promise<void> | null = null;

function initOci(): Promise<void> {
  if (!ociReady) {
    ociReady = (async () => {
      const ssm = new SSMClient({ region });
      const resp = await ssm.send(new GetParameterCommand({ Name: OCI_KEY_SSM_NAME, WithDecryption: true }));
      const privateKeyPem = Buffer.from(resp.Parameter?.Value ?? '', 'base64').toString('utf8');
      ociSecrets.configure({ privateKeyPem });
    })();
  }
  return ociReady;
}

async function getTeamsApiKey(): Promise<string> {
  if (cachedApiKey) return cachedApiKey;
  await initOci();
  cachedApiKey = (await ociSecrets.getSecretByOcid(TEAMS_API_KEY_SECRET_OCID)).trim();
  return cachedApiKey;
}

async function getTenant(tenantId: string) {
  const res = await dynamo.send(new GetItemCommand({ TableName: TENANT_TABLE, Key: { tenant_id: { S: tenantId } } }));
  return res.Item || null;
}

async function mark(tenantId: string, fields: Record<string, string | number | null>) {
  const names: Record<string, string> = {};
  const values: Record<string, any> = {};
  const sets: string[] = [];
  let i = 0;
  for (const [k, v] of Object.entries(fields)) {
    i++; names[`#n${i}`] = k; const vk = `:v${i}`;
    if (v === null) { sets.push(`#n${i} = :null`); values[':null'] = { NULL: true }; }
    else if (typeof v === 'number') { values[vk] = { N: String(v) }; sets.push(`#n${i} = ${vk}`); }
    else { values[vk] = { S: v }; sets.push(`#n${i} = ${vk}`); }
  }
  if (!sets.length) return;
  await dynamo.send(new UpdateItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
    UpdateExpression: 'SET ' + sets.join(', '),
    ExpressionAttributeNames: names,
    ExpressionAttributeValues: values,
  }));
}

function nextRetryIso(status: number): string {
  // Teams API can be limited (2/day). On 429 wait 12 hours; otherwise 30 minutes.
  const ms = status === 429 ? 12 * 60 * 60 * 1000 : 30 * 60 * 1000;
  return new Date(Date.now() + ms).toISOString();
}

export const handler = async (event: any) => {
  const detail = event?.detail || event;
  const tenantId = detail?.tenant_id;
  if (!tenantId) {
    console.warn('[delete-tenant-worker] missing tenant_id', JSON.stringify(event).slice(0, 500));
    return { ok: false, error: 'missing tenant_id' };
  }

  const item = await getTenant(tenantId);
  if (!item) {
    console.warn('[delete-tenant-worker] tenant not found', tenantId);
    return { ok: false, error: 'tenant_not_found' };
  }
  const status = item.status?.S || '';
  if (status === 'deleted') return { ok: true, tenant_id: tenantId, status: 'deleted' };

  const attempts = Number(item.delete_attempts?.N || '0') + 1;
  const now = new Date().toISOString();
  await mark(tenantId, { status: 'delete_in_progress', delete_attempts: attempts, last_delete_attempt_at: now });

  try {
    const apiKey = await getTeamsApiKey();
    const url = `${TEAMS_BASE}/api/v1/tenants/${encodeURIComponent(tenantId)}`;
    const res = await fetch(url, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${apiKey}`, Accept: 'application/json' },
    });
    const text = await res.text();
    console.log('[delete-tenant-worker] delete response', JSON.stringify({ tenantId, status: res.status, body: text.slice(0, 500) }));

    if (res.status === 204 || res.status === 404) {
      await mark(tenantId, { status: 'deleted', deleted_at: now, last_delete_error: null, next_delete_attempt_at: null });
      // Ensure mapping removed
      const owner = item.created_by_sub?.S;
      if (owner) {
        await dynamo.send(new DeleteItemCommand({ TableName: TENANT_MAP_TABLE, Key: { userId: { S: owner }, tenantId: { S: tenantId } } })).catch(() => {});
      }
      return { ok: true, tenant_id: tenantId, status: 'deleted' };
    }

    if (res.status === 429 || res.status >= 500) {
      await mark(tenantId, {
        status: 'delete_pending_retry',
        last_delete_error: `HTTP ${res.status}: ${text.slice(0, 500)}`,
        next_delete_attempt_at: nextRetryIso(res.status),
      });
      return { ok: false, tenant_id: tenantId, status: 'delete_pending_retry', httpStatus: res.status };
    }

    // Non-retryable client error
    await mark(tenantId, {
      status: 'delete_failed',
      last_delete_error: `HTTP ${res.status}: ${text.slice(0, 500)}`,
      next_delete_attempt_at: null,
    });
    return { ok: false, tenant_id: tenantId, status: 'delete_failed', httpStatus: res.status };
  } catch (err: any) {
    console.error('[delete-tenant-worker] error', err?.message || err);
    await mark(tenantId, {
      status: 'delete_pending_retry',
      last_delete_error: err?.message || String(err),
      next_delete_attempt_at: nextRetryIso(500),
    });
    return { ok: false, tenant_id: tenantId, status: 'delete_pending_retry' };
  }
};
