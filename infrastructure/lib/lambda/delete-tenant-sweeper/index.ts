import { DynamoDBClient, ScanCommand } from '@aws-sdk/client-dynamodb';
import { EventBridgeClient, PutEventsCommand } from '@aws-sdk/client-eventbridge';

const region = process.env.AWS_REGION ?? 'us-east-1';
const dynamo = new DynamoDBClient({ region });
const eb = new EventBridgeClient({ region });

const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';

export const handler = async () => {
  const now = new Date().toISOString();
  const res = await dynamo.send(new ScanCommand({
    TableName: TENANT_TABLE,
    FilterExpression: '#status = :s AND (attribute_not_exists(next_delete_attempt_at) OR next_delete_attempt_at <= :now)',
    ExpressionAttributeNames: { '#status': 'status' },
    ExpressionAttributeValues: { ':s': { S: 'delete_pending_retry' }, ':now': { S: now } },
  }));

  const items = res.Items || [];
  let queued = 0;
  for (const item of items) {
    const tenantId = item.tenant_id?.S;
    if (!tenantId) continue;
    await eb.send(new PutEventsCommand({
      Entries: [{
        Source: 'auth0.provisioner',
        DetailType: 'tenant.deactivate_requested',
        Detail: JSON.stringify({ tenant_id: tenantId, source: 'sweeper' }),
        EventBusName: 'default',
      }],
    }));
    queued++;
  }
  console.log('[delete-tenant-sweeper] queued retries', { due: items.length, queued });
  return { ok: true, due: items.length, queued };
};
