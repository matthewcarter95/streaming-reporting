import { DynamoDBClient, GetItemCommand, UpdateItemCommand, DeleteItemCommand } from '@aws-sdk/client-dynamodb';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamo = new DynamoDBClient({ region });
const eb = new EventBridgeClient({ region });

const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';
const TENANT_MAP_TABLE = process.env.TENANT_MAP_TABLE ?? 'dvly-user-tenant-map';
const TRUSTED_ISSUERS = (process.env.TRUSTED_ISSUERS ?? '').split(',').filter(Boolean);
const TRUSTED_PROXY_SUBS = (process.env.TRUSTED_PROXY_SUBS ?? '').split(',').map(s => s.trim()).filter(Boolean);

interface Event {
  pathParameters?: Record<string, string>;
  headers?: Record<string, string>;
  requestContext?: { authorizer?: { lambda?: { userId?: string } } };
  body?: string;
}

function response(statusCode: number, body: unknown) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
    body: JSON.stringify(body),
  };
}

async function getTenant(tenantId: string) {
  const res = await dynamo.send(new GetItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
  }));
  return res.Item || null;
}

async function ownerSubForTenant(tenantId: string): Promise<string | null> {
  // TENANT_MAP_TABLE keyed by userId+tenantId; owner lookup by scanning tenant table record
  const item = await getTenant(tenantId);
  return item?.created_by_sub?.S || null;
}

export const handler = async (event: Event) => {
  const tenantId = event.pathParameters?.tenantId;
  if (!tenantId) return response(400, { error: 'Missing tenantId' });

  // Authorizer context provides effective userId (handles trusted proxy delegation)
  const callerSub = event.requestContext?.authorizer?.lambda?.userId;
  if (!callerSub) return response(401, { error: 'Unauthorized' });

  const item = await getTenant(tenantId);
  if (!item) return response(404, { error: 'Tenant not found' });

  const owner = item.created_by_sub?.S;
  if (!owner || owner !== callerSub) {
    return response(403, { error: 'Not authorized to deactivate this tenant' });
  }

  const status = item.status?.S || '';
  if (['deleted', 'delete_requested', 'delete_pending_retry'].includes(status)) {
    return response(200, {
      ok: true,
      tenant_id: tenantId,
      tenant_name: item.tenant_name?.S,
      status,
      message: 'Tenant is already being or has been deactivated.',
    });
  }

  const now = new Date().toISOString();
  const name = item.tenant_name?.S || tenantId;

  // Mark tenant as deactivation requested (keep audit record; name cannot be reused)
  await dynamo.send(new UpdateItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
    UpdateExpression: 'SET #status = :s, delete_requested_at = :now, delete_requested_by = :by, delete_attempts = if_not_exists(delete_attempts, :zero)',
    ExpressionAttributeNames: { '#status': 'status' },
    ExpressionAttributeValues: {
      ':s': { S: 'delete_requested' },
      ':now': { S: now },
      ':by': { S: callerSub },
      ':zero': { N: '0' },
    },
  }));

  // Remove ownership mapping so tenant disappears from user's tenant list immediately.
  await dynamo.send(new DeleteItemCommand({
    TableName: TENANT_MAP_TABLE,
    Key: { userId: { S: owner }, tenantId: { S: tenantId } },
  })).catch((err) => {
    console.warn('[deactivate] ownership delete failed (continuing):', err?.message || err);
  });

  // Emit event for async deletion worker (Auth0 Teams API has 2/day limit)
  await eb.send(new PutEventsCommand({
    Entries: [{
      Source: 'auth0.provisioner',
      DetailType: 'tenant.deactivate_requested',
      Detail: JSON.stringify({ tenant_id: tenantId, tenant_name: name, domain: item.domain?.S, requested_by: callerSub, requested_at: now }),
      EventBusName: 'default',
    }],
  }));

  return response(202, {
    ok: true,
    tenant_id: tenantId,
    tenant_name: name,
    status: 'delete_requested',
    message: `Deactivation requested for "${name}". The tenant was removed from your list and Auth0 tenant deletion has been queued. The friendly name cannot be reused.`,
  });
};
