import { DynamoDBClient, GetItemCommand } from '@aws-sdk/client-dynamodb';

const dynamo       = new DynamoDBClient({ region: process.env.AWS_REGION ?? 'us-east-1' });
const TENANT_TABLE = process.env.TENANT_TABLE ?? 'auth0-provisioned-tenants';

function response(statusCode: number, body: unknown) {
  return {
    statusCode,
    headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' },
    body: JSON.stringify(body),
  };
}

export const handler = async (event: { pathParameters?: Record<string, string> }) => {
  const tenantId = event.pathParameters?.['tenantId'];
  if (!tenantId) return response(400, { error: 'Missing tenantId path parameter' });

  const result = await dynamo.send(new GetItemCommand({
    TableName: TENANT_TABLE,
    Key: { tenant_id: { S: tenantId } },
  }));

  if (!result.Item) return response(404, { error: 'Tenant not found' });

  const item = result.Item;
  let verificationMethods: unknown[] = [];
  try {
    const raw = item['custom_domain_verification_methods']?.S;
    if (raw) verificationMethods = JSON.parse(raw) as unknown[];
  } catch {
    verificationMethods = [];
  }
  return response(200, {
    tenant_id:        item['tenant_id']?.S,
    tenant_name:      item['tenant_name']?.S,
    domain:           item['domain']?.S,
    region:           item['region']?.S,
    type:             item['type']?.S,
    status:           item['status']?.S,
    ...(item['agent']?.S ? { agent: item['agent'].S } : {}),
    ...(item['enable_idv']?.BOOL !== undefined ? { enable_idv: item['enable_idv'].BOOL } : {}),
    ...(item['custom_domain_skipped']?.BOOL !== undefined ? { custom_domain_skipped: item['custom_domain_skipped'].BOOL } : {}),
    created_at:       item['created_at']?.S,
    created_by_sub:   item['created_by_sub']?.S,
    created_by_email: item['created_by_email']?.S,
    ...(item['created_by_phone']?.S ? { created_by_phone: item['created_by_phone'].S } : {}),
    ...(item['custom_domain']?.S ? { custom_domain: item['custom_domain'].S } : {}),
    ...(item['custom_domain_app_url']?.S ? { custom_domain_app_url: item['custom_domain_app_url'].S } : {}),
    ...(item['custom_domain_apex']?.S ? { custom_domain_apex: item['custom_domain_apex'].S } : {}),
    ...(item['custom_domain_rp_id']?.S ? { custom_domain_rp_id: item['custom_domain_rp_id'].S } : {}),
    ...(item['custom_domain_id']?.S ? { custom_domain_id: item['custom_domain_id'].S } : {}),
    ...(item['custom_domain_status']?.S ? { custom_domain_status: item['custom_domain_status'].S } : {}),
    ...(item['custom_domain_verification_status']?.S ? { custom_domain_verification_status: item['custom_domain_verification_status'].S } : {}),
    ...(item['custom_domain_cname_name']?.S ? { custom_domain_cname_name: item['custom_domain_cname_name'].S } : {}),
    ...(item['custom_domain_cname_value']?.S ? { custom_domain_cname_value: item['custom_domain_cname_value'].S } : {}),
    ...(item['custom_domain_error']?.S ? { custom_domain_error: item['custom_domain_error'].S } : {}),
    ...(verificationMethods.length ? { custom_domain_verification_methods: verificationMethods } : {}),
    ...(item['delete_requested_at']?.S ? { delete_requested_at: item['delete_requested_at'].S } : {}),
    ...(item['deleted_at']?.S ? { deleted_at: item['deleted_at'].S } : {}),
    ...(item['last_delete_error']?.S ? { last_delete_error: item['last_delete_error'].S } : {}),
    ...(item['next_delete_attempt_at']?.S ? { next_delete_attempt_at: item['next_delete_attempt_at'].S } : {}),
    ...(item['error']?.S ? { error: item['error'].S } : {}),
  });
};
