import { AttributeValue, DynamoDBClient, GetItemCommand, UpdateItemCommand } from '@aws-sdk/client-dynamodb';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamo = new DynamoDBClient({ region });
const eb = new EventBridgeClient({ region });

const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';

interface Event {
  pathParameters?: Record<string, string>;
  body?: string | null;
  requestContext?: { authorizer?: { lambda?: { userId?: string } } };
}

function response(statusCode: number, body: unknown) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
    body: JSON.stringify(body),
  };
}

function normalizeHostname(input: unknown): string | null {
  const host = String(input ?? '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/[/?#].*$/, '')
    .replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host) ? host : null;
}

export const handler = async (event: Event) => {
  const tenantId = event.pathParameters?.tenantId;
  if (!tenantId) return response(400, { error: 'Missing tenantId' });

  const callerSub = event.requestContext?.authorizer?.lambda?.userId;
  if (!callerSub) return response(401, { error: 'Unauthorized' });

  let req: Record<string, unknown> = {};
  try {
    if (event.body) req = JSON.parse(event.body);
  } catch {
    return response(400, { error: 'Invalid JSON body' });
  }

  if (req.enable_idv !== undefined && typeof req.enable_idv !== 'boolean') {
    return response(400, { error: 'enable_idv must be a boolean' });
  }

  const enableIdv = req.enable_idv === true;
  const requestedHostname = normalizeHostname(req.custom_domain_hostname);
  if (req.custom_domain_hostname && !requestedHostname) {
    return response(400, { error: 'Invalid custom domain hostname' });
  }

  const result = await dynamo.send(new GetItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
  }));
  const item = result.Item;
  if (!item) return response(404, { error: 'Tenant not found' });

  const owner = item.created_by_sub?.S;
  if (!owner || owner !== callerSub) {
    return response(403, { error: 'Not authorized to update this tenant' });
  }

  const status = item.status?.S || '';
  if (['deleted', 'delete_requested', 'delete_pending_retry'].includes(status)) {
    return response(409, { error: 'Tenant is being deactivated' });
  }

  const domain = item.domain?.S;
  if (!domain) return response(400, { error: 'Tenant has no domain' });

  const now = new Date().toISOString();
  const expressionValues: Record<string, AttributeValue> = {
    ':status': { S: 'provisioning' },
    ':enableIdv': { BOOL: enableIdv },
    ':customDomainSkipped': { BOOL: !requestedHostname },
    ':now': { S: now },
    ...(requestedHostname ? { ':customDomainHostname': { S: requestedHostname } } : {}),
  };

  await dynamo.send(new UpdateItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
    UpdateExpression:
      `SET #status = :status, enable_idv = :enableIdv, custom_domain_skipped = :customDomainSkipped, options_updated_at = :now` +
      (requestedHostname ? ', custom_domain_hostname = :customDomainHostname' : ' REMOVE custom_domain_hostname'),
    ExpressionAttributeNames: { '#status': 'status' },
    ExpressionAttributeValues: expressionValues,
  }));

  const detail: Record<string, unknown> = {
    tenant_id: tenantId,
    domain,
    region: item.region?.S ?? 'us',
    type: item.type?.S ?? 'dev',
    enable_idv: enableIdv,
    custom_domain_skipped: !requestedHostname,
    options_updated_at: now,
  };
  if (item.agent?.S) detail.agent = item.agent.S;
  if (requestedHostname) detail.custom_domain_hostname = requestedHostname;

  try {
    await eb.send(new PutEventsCommand({
      Entries: [{
        Source: 'auth0.provisioner',
        DetailType: 'tenant.provisioned',
        Detail: JSON.stringify(detail),
        EventBusName: 'default',
      }],
    }));
  } catch (err) {
    const message = (err as Error).message;
    await dynamo.send(new UpdateItemCommand({
      TableName: TENANT_TABLE,
      Key: { tenant_id: { S: tenantId } },
      UpdateExpression: 'SET #status = :status, error = :error',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: { ':status': { S: 'failed' }, ':error': { S: message } },
    })).catch(() => undefined);
    return response(502, { error: `Could not queue tenant updates: ${message}` });
  }

  return response(202, {
    ok: true,
    tenant_id: tenantId,
    status: 'provisioning',
    enable_idv: enableIdv,
    custom_domain_hostname: requestedHostname,
    custom_domain_skipped: !requestedHostname,
    message: requestedHostname
      ? 'IDV and custom domain updates are being applied.'
      : 'IDV settings are being applied and the custom domain was skipped.',
  });
};
