import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as apigatewayv2 from 'aws-cdk-lib/aws-apigatewayv2';
import * as integrations from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as authorizers from 'aws-cdk-lib/aws-apigatewayv2-authorizers';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as route53 from 'aws-cdk-lib/aws-route53';
import * as route53Targets from 'aws-cdk-lib/aws-route53-targets';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import { NodejsFunction, OutputFormat } from 'aws-cdk-lib/aws-lambda-nodejs';
import { Construct } from 'constructs';
import * as path from 'path';
import { StorageStack } from './storageStack';

interface ApiStackProps extends cdk.StackProps {
  storageStack: StorageStack;
}

export class ApiStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: ApiStackProps) {
    super(scope, id, props);

    const { eventsBucket, athenaWorkgroup, tenantMappingTable } = props.storageStack;

    // Analytics pipeline resources created by ingestStack.ts. Their names are
    // stable, so the ARNs are constructed directly (no cross-stack reference).
    const deliveryStreamArn = (this.node.tryGetContext('deliveryStreamArn') as string | undefined)
      ?? `arn:aws:firehose:${this.region}:${this.account}:deliverystream/auth0-events-analytics`;
    const ebFirehoseRoleArn = (this.node.tryGetContext('ebFirehoseRoleArn') as string | undefined)
      ?? `arn:aws:iam::${this.account}:role/auth0-analytics-eb-firehose-role`;

    const auth0Domain = this.node.tryGetContext('auth0Domain') as string;
    const auth0Audience = this.node.tryGetContext('auth0Audience') as string;
    const tenantClaim = (this.node.tryGetContext('tenantClaim') as string | undefined) ?? 'sub';
    const corsOrigins = ((this.node.tryGetContext('corsOrigins') as string | undefined) ?? '*').split(',');

    // ── MCP public endpoint ────────────────────────────────────────────────────
    // The tenant MCP server is published on a stable custom domain so that the
    // per-tenant OAuth resource identifier (and the protected-resource metadata
    // URL that third-party agents discover) is a clean, permanent URL rather
    // than the raw execute-api endpoint.
    const mcpDomainName      = (this.node.tryGetContext('mcpDomainName')      as string | undefined) ?? 'ciam-mcp.dvlysolutions.com';
    const mcpHostedZoneId    = (this.node.tryGetContext('mcpHostedZoneId')    as string | undefined) ?? 'Z01308961Z6O5C3EZ6GNV';
    const mcpHostedZoneName  = (this.node.tryGetContext('mcpHostedZoneName')  as string | undefined) ?? 'dvlysolutions.com';
    const mcpBaseUrl         = `https://${mcpDomainName}`;

    // Third-party MCP clients registered via CIMD. Each URL is imported into
    // every new tenant so the respective agent can initiate OAuth without manual
    // app registration. Override per-deployment via CDK context if needed.
    const claudeCimdUrl     = (this.node.tryGetContext('claudeCimdUrl')    as string | undefined) ?? 'https://claude.ai/oauth/claude-code-client-metadata';
    const claudeWebCimdUrl  = (this.node.tryGetContext('claudeWebCimdUrl') as string | undefined) ?? 'https://claude.ai/oauth/mcp-oauth-client-metadata';
    const vscodeCimdUrl     = (this.node.tryGetContext('vscodeCimdUrl')    as string | undefined) ?? 'https://vscode.dev/oauth/client-metadata.json';
    const copilotCimdUrl    = (this.node.tryGetContext('copilotCimdUrl')   as string | undefined) ?? 'https://github.com/copilot/cli/client-metadata.json';
    const zedCimdUrl        = (this.node.tryGetContext('zedCimdUrl')       as string | undefined) ?? 'https://zed.dev/oauth/client-metadata.json';

    // Enterprise OIDC connector: the tenant federates to our own ciam tenant.
    const ciamOidcDiscoveryUrl    = (this.node.tryGetContext('ciamOidcDiscoveryUrl')    as string | undefined) ?? 'https://ciam.dvlysolutions.com/.well-known/openid-configuration';
    const ciamOidcClientId        = (this.node.tryGetContext('ciamOidcClientId')        as string | undefined) ?? '';
    const ciamOidcClientSecretOcid = (this.node.tryGetContext('ciamOidcClientSecretOcid') as string | undefined) ?? '';

    // The authorizer trusts tokens issued by the custom domain.
    // Auth0 custom domains issue tokens whose `iss` is the custom domain, not
    // the underlying tenant URL, so we only need the one issuer here.
    const trustedIssuers = `https://${auth0Domain}/`;

    // Subs allowed to act on behalf of an end-user via the X-Auth0-Sub header
    // (e.g. the chatbot's M2M client). Used by the authorizer and the
    // provision-tenant / mcp-tenant Lambdas for trusted-proxy delegation.
    const trustedProxySubs = (this.node.tryGetContext('trustedProxySubs') as string | undefined) ?? '';

    // ── OCI Vault Secrets ──────────────────────────────────────────────────────
    // Static and per-tenant secrets live in OCI Vault (Oracle Cloud). The
    // Lambdas authenticate with OCI Signature v1 using an RSA key; the key PEM
    // is stored (base64) in AWS SSM Parameter Store and fetched at cold start.
    const ociRegion          = (this.node.tryGetContext('ociRegion')          as string | undefined) ?? 'us-ashburn-1';
    const ociTenancyOcid     = (this.node.tryGetContext('ociTenancyOcid')     as string | undefined) ?? '';
    const ociUserOcid        = (this.node.tryGetContext('ociUserOcid')        as string | undefined) ?? '';
    const ociKeyFingerprint  = (this.node.tryGetContext('ociKeyFingerprint')  as string | undefined) ?? '';
    const ociKeySsmName      = (this.node.tryGetContext('ociKeySsmName')      as string | undefined) ?? '/dvly/oci/private-key';
    const ociVaultOcid       = (this.node.tryGetContext('ociVaultOcid')       as string | undefined) ?? '';
    const ociCompartmentOcid = (this.node.tryGetContext('ociCompartmentOcid') as string | undefined) ?? '';
    const ociKeyId           = (this.node.tryGetContext('ociKeyId')           as string | undefined) ?? '';

    const teamsApiKeySecretOcid   = (this.node.tryGetContext('teamsApiKeySecretOcid')   as string | undefined) ?? '';
    const personaApiKeySecretOcid = (this.node.tryGetContext('personaApiKeySecretOcid') as string | undefined) ?? '';

    // ── Metronome / Stripe (Dvly customer provisioning) ──────────────────────
    // A Dvly customer can own many tenants, so the provisioner looks the billing
    // customer up by ingest alias and creates it only when missing (see
    // provision-tenant/ensureDvlyCustomer). Tokens are held in OCI Vault; the
    // writer token manages Metronome customers, the ingest token is only used by
    // auth0-metronome-meter.
    const metronomeBaseUrl            = (this.node.tryGetContext('metronomeBaseUrl')            as string | undefined) ?? 'https://api.metronome.com';
    const metronomeCustomerTokenOcid  = (this.node.tryGetContext('metronomeCustomerTokenOcid')  as string | undefined) ?? '';
    const stripeCustomerSecretOcid    = (this.node.tryGetContext('stripeCustomerSecretOcid')    as string | undefined) ?? '';

    const ociEnv = {
      OCI_REGION:           ociRegion,
      OCI_TENANCY_OCID:     ociTenancyOcid,
      OCI_USER_OCID:        ociUserOcid,
      OCI_KEY_FINGERPRINT:  ociKeyFingerprint,
      OCI_KEY_SSM_NAME:     ociKeySsmName,
      OCI_VAULT_OCID:       ociVaultOcid,
      OCI_COMPARTMENT_OCID: ociCompartmentOcid,
      OCI_KEY_ID:           ociKeyId,
    };

    // Shared layer with the OCI Vault reader/writer (OCI Signature v1).
    const ociSecretsLayer = new lambda.LayerVersion(this, 'OciSecretsLayer', {
      layerVersionName: 'dvly-oci-secrets',
      code: lambda.Code.fromAsset(path.join(__dirname, '../../layers/oci-secrets')),
      compatibleRuntimes: [lambda.Runtime.NODEJS_22_X],
      description: 'Read/write secrets in OCI Vault via OCI Signature v1 (RSA-SHA256)',
    });

    // The OCI private key is fetched from SSM (SecureString) at cold start.
    const grantOciKeyRead = (fn: lambda.Function) => {
      fn.addToRolePolicy(new iam.PolicyStatement({
        actions: ['ssm:GetParameter'],
        resources: [`arn:aws:ssm:${this.region}:${this.account}:parameter${ociKeySsmName}`],
      }));
      fn.addToRolePolicy(new iam.PolicyStatement({
        actions: ['kms:Decrypt'],
        resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`],
      }));
    };

    // Lambda authorizer — validates JWTs from any trusted issuer
    const authorizerLogGroup = new logs.LogGroup(this, 'AuthorizerLogGroup', {
      logGroupName: '/aws/lambda/auth0-analytics-authorizer',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const authorizerFn = new NodejsFunction(this, 'AuthorizerFunction', {
      functionName: 'auth0-analytics-authorizer',
      entry: path.join(__dirname, '../lambda/authorizer/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(10),
      memorySize: 128,
      logGroup: authorizerLogGroup,
      environment: {
        TRUSTED_ISSUERS: trustedIssuers,
        AUTH0_AUDIENCE: auth0Audience,
        TENANT_MAPPING_TABLE: tenantMappingTable.tableName,
        TRUSTED_PROXY_SUBS: trustedProxySubs,
      },
      bundling: {
        // jose and @aws-sdk/client-dynamodb must be bundled; NOT available in the runtime layer
        externalModules: [],
        minify: true,
      },
    });

    // Grant the authorizer read access to the tenant-mapping table
    tenantMappingTable.grantReadData(authorizerFn);

    const lambdaAuthorizer = new authorizers.HttpLambdaAuthorizer(
      'Auth0LambdaAuthorizer',
      authorizerFn,
      {
        authorizerName: 'auth0-multi-issuer',
        responseTypes: [authorizers.HttpLambdaResponseType.SIMPLE],
        // Caching MUST be off: the authorizer honors trusted-proxy delegation
        // via the X-Auth0-Sub header, but the cache is keyed on the JWT alone
        // (identitySource is Authorization only). With caching on, the first
        // request's tenant set would be replayed for every later request that
        // reuses the same M2M token — leaking tenants across end-users. TTL 0
        // disables the cache so each request re-resolves tenants.
        resultsCacheTtl: cdk.Duration.seconds(0),
        identitySource: ['$request.header.Authorization'],
      },
    );

    const reportingLogGroup = new logs.LogGroup(this, 'ReportingLogGroup', {
      logGroupName: '/aws/lambda/auth0-analytics-reports',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const reportingFn = new NodejsFunction(this, 'ReportingFunction', {
      functionName: 'auth0-analytics-reports',
      entry: path.join(__dirname, '../lambda/reports/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      logGroup: reportingLogGroup,
      environment: {
        ATHENA_DATABASE: 'auth0_events',
        ATHENA_TABLE: 'logs',
        ATHENA_WORKGROUP: athenaWorkgroup.name,
        S3_RESULTS_BUCKET: eventsBucket.bucketName,
        TENANT_CLAIM: tenantClaim,
      },
      bundling: {
        // @aws-sdk/* is available in the Lambda Node 20 runtime
        externalModules: ['@aws-sdk/*'],
        minify: true,
      },
    });

    // Athena + Glue + S3 permissions for the reporting Lambda
    reportingFn.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        'athena:StartQueryExecution',
        'athena:GetQueryExecution',
        'athena:GetQueryResults',
        'athena:StopQueryExecution',
      ],
      resources: [
        `arn:aws:athena:${this.region}:${this.account}:workgroup/${athenaWorkgroup.name}`,
      ],
    }));

    reportingFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['glue:GetDatabase', 'glue:GetTable', 'glue:GetPartitions'],
      resources: [
        `arn:aws:glue:${this.region}:${this.account}:catalog`,
        `arn:aws:glue:${this.region}:${this.account}:database/auth0_events`,
        `arn:aws:glue:${this.region}:${this.account}:table/auth0_events/logs`,
      ],
    }));

    // Read events data and write Athena results
    eventsBucket.grantRead(reportingFn);
    eventsBucket.grantPut(reportingFn, 'athena-results/*');

    const teamsSlug           = (this.node.tryGetContext('teamsSlug')          as string | undefined) ?? '';
    const defaultLocality     = (this.node.tryGetContext('defaultLocality')    as string | undefined) ?? 'us';

    const provisionerLogGroup = new logs.LogGroup(this, 'ProvisionerLogGroup', {
      logGroupName: '/aws/lambda/auth0-tenant-provisioner',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const provisionFn = new NodejsFunction(this, 'TenantProvisionerFunction', {
      functionName: 'auth0-tenant-provisioner',
      entry: path.join(__dirname, '../lambda/provision-tenant/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(60),
      memorySize: 256,
      logGroup: provisionerLogGroup,
      environment: {
        TRUSTED_ISSUERS:            trustedIssuers,
        TEAMS_SLUG:                 teamsSlug,
        TEAMS_API_KEY_SECRET_OCID:  teamsApiKeySecretOcid,
        DEFAULT_LOCALITY:           defaultLocality,
        TRUSTED_PROXY_SUBS:         trustedProxySubs,
        TENANT_MAP_TABLE:           tenantMappingTable.tableName,
        METRONOME_BASE_URL:         metronomeBaseUrl,
        METRONOME_CUSTOMER_TOKEN_OCID: metronomeCustomerTokenOcid,
        STRIPE_CUSTOMER_SECRET_OCID:   stripeCustomerSecretOcid,
        ...ociEnv,
      },
      layers: [ociSecretsLayer],
      bundling: {
        externalModules: ['@aws-sdk/*', 'dvly-oci-secrets'],
        minify: true,
      },
    });

    // DynamoDB table for tenant provisioning status
    const tenantTable = new dynamodb.Table(this, 'TenantTable', {
      tableName: 'auth0-provisioned-tenants',
      partitionKey: { name: 'tenant_id', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    // GSI: query all tenants created by a given user (by Auth0 sub)
    tenantTable.addGlobalSecondaryIndex({
      indexName: 'by-creator',
      partitionKey: { name: 'created_by_sub', type: dynamodb.AttributeType.STRING },
      sortKey:      { name: 'created_at',     type: dynamodb.AttributeType.STRING },
      projectionType: dynamodb.ProjectionType.ALL,
    });

    // The reporting Lambda resolves tenant UUIDs -> slugs (tenant_name) via this
    // table so Athena queries hit the correct partition.
    reportingFn.addEnvironment('PROVISIONED_TENANTS_TABLE', tenantTable.tableName);
    tenantTable.grantReadData(reportingFn);

    // Provision Lambda: write status + publish EventBridge event
    provisionFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['dynamodb:PutItem'],
      resources: [tenantTable.tableArn],
    }));
    provisionFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:PutEvents'],
      resources: [`arn:aws:events:${this.region}:${this.account}:event-bus/default`],
    }));
    provisionFn.addEnvironment('TENANT_TABLE', tenantTable.tableName);
    provisionFn.addEnvironment('TENANT_MAP_TABLE', tenantMappingTable.tableName);
    // The provisioner records ownership (userId -> tenantId) when it creates a tenant
    tenantMappingTable.grantWriteData(provisionFn);
    // Needed for friendly-name reuse check (scan by tenant_name).
    provisionFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['dynamodb:Scan'],
      resources: [tenantTable.tableArn],
    }));

    // Status Lambda
    const statusLogGroup = new logs.LogGroup(this, 'StatusLogGroup', {
      logGroupName: '/aws/lambda/auth0-tenant-status',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const statusFn = new NodejsFunction(this, 'StatusFunction', {
      functionName: 'auth0-tenant-status',
      entry: path.join(__dirname, '../lambda/status-tenant/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(10),
      memorySize: 128,
      logGroup: statusLogGroup,
      environment: { TENANT_TABLE: tenantTable.tableName },
      bundling: { externalModules: ['@aws-sdk/*'], minify: true },
    });
    tenantTable.grantReadData(statusFn);

    const optionsFn = new NodejsFunction(this, 'TenantOptionsFunction', {
      functionName: 'auth0-tenant-options',
      entry: path.join(__dirname, '../lambda/update-tenant-options/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(15),
      memorySize: 256,
      logGroup: new logs.LogGroup(this, 'TenantOptionsLogGroup', {
        logGroupName: '/aws/lambda/auth0-tenant-options',
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: { TENANT_TABLE: tenantTable.tableName },
      bundling: { externalModules: ['@aws-sdk/*'], minify: true },
    });
    tenantTable.grantReadWriteData(optionsFn);
    optionsFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:PutEvents'],
      resources: [`arn:aws:events:${this.region}:${this.account}:event-bus/default`],
    }));

    // Deactivate tenant (removes mapping; queues Auth0 Teams deletion)
    const deactivateFn = new NodejsFunction(this, 'TenantDeactivateFunction', {
      functionName: 'auth0-tenant-deactivate',
      entry: path.join(__dirname, '../lambda/deactivate-tenant/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(15),
      memorySize: 256,
      logGroup: new logs.LogGroup(this, 'DeactivateLogGroup', {
        logGroupName: '/aws/lambda/auth0-tenant-deactivate',
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: {
        TENANT_TABLE: tenantTable.tableName,
        TENANT_MAP_TABLE: tenantMappingTable.tableName,
      },
      bundling: { externalModules: ['@aws-sdk/*'], minify: true },
    });
    tenantTable.grantReadWriteData(deactivateFn);
    tenantMappingTable.grantReadWriteData(deactivateFn);
    deactivateFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:PutEvents'],
      resources: [`arn:aws:events:${this.region}:${this.account}:event-bus/default`],
    }));

    // Worker: performs Auth0 Teams tenant deletion (retriable; Teams may be 2/day limited)
    const deleteWorkerFn = new NodejsFunction(this, 'TenantDeleteWorkerFunction', {
      functionName: 'auth0-tenant-delete-worker',
      entry: path.join(__dirname, '../lambda/delete-tenant-worker/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(30),
      memorySize: 256,
      logGroup: new logs.LogGroup(this, 'DeleteWorkerLogGroup', {
        logGroupName: '/aws/lambda/auth0-tenant-delete-worker',
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: {
        TENANT_TABLE: tenantTable.tableName,
        TENANT_MAP_TABLE: tenantMappingTable.tableName,
        TEAMS_SLUG: teamsSlug,
        TEAMS_API_KEY_SECRET_OCID: teamsApiKeySecretOcid,
        ...ociEnv,
      },
      layers: [ociSecretsLayer],
      bundling: { externalModules: ['@aws-sdk/*', 'dvly-oci-secrets'], minify: true },
    });
    tenantTable.grantReadWriteData(deleteWorkerFn);
    tenantMappingTable.grantReadWriteData(deleteWorkerFn);
    grantOciKeyRead(deleteWorkerFn);

    // Sweeper: retries delete_pending_retry tenants (handles 429/Teams daily limits)
    const deleteSweeperFn = new NodejsFunction(this, 'TenantDeleteSweeperFunction', {
      functionName: 'auth0-tenant-delete-sweeper',
      entry: path.join(__dirname, '../lambda/delete-tenant-sweeper/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(60),
      memorySize: 256,
      logGroup: new logs.LogGroup(this, 'DeleteSweeperLogGroup', {
        logGroupName: '/aws/lambda/auth0-tenant-delete-sweeper',
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      }),
      environment: {
        TENANT_TABLE: tenantTable.tableName,
      },
      bundling: { externalModules: ['@aws-sdk/*'], minify: true },
    });
    tenantTable.grantReadData(deleteSweeperFn);
    deleteSweeperFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:PutEvents'],
      resources: [`arn:aws:events:${this.region}:${this.account}:event-bus/default`],
    }));

    new events.Rule(this, 'TenantDeactivateRequestedRule', {
      ruleName: 'auth0-tenant-deactivate-requested',
      description: 'Triggers Auth0 Teams tenant deletion when deactivation is requested',
      eventPattern: {
        source: ['auth0.provisioner'],
        detailType: ['tenant.deactivate_requested'],
      },
      targets: [new targets.LambdaFunction(deleteWorkerFn, { retryAttempts: 2 })],
    });

    new events.Rule(this, 'TenantDeleteRetryRule', {
      ruleName: 'auth0-tenant-delete-retry-sweeper',
      description: 'Retries pending Auth0 tenant deletions (Teams API rate limits)',
      schedule: events.Schedule.rate(cdk.Duration.hours(1)),
      targets: [new targets.LambdaFunction(deleteSweeperFn)],
    });

    // Configure Lambda — runs after tenant creation to replicate the d_tenant
    // Terraform config (Actions, connection, log stream, prompt, portal) via
    // direct Management API calls, triggered by the tenant.provisioned event.
    const personaDomain = (this.node.tryGetContext('personaDomain') as string | undefined) ?? 'withpersona.com';
    const personaInquiryTemplateId = this.node.tryGetContext('personaInquiryTemplateId') as string;

    const configureLogGroup = new logs.LogGroup(this, 'ConfigureLogGroup', {
      logGroupName: '/aws/lambda/auth0-tenant-configurer',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const configureFn = new NodejsFunction(this, 'TenantConfigurerFunction', {
      functionName: 'auth0-tenant-configurer',
      entry: path.join(__dirname, '../lambda/configure-tenant/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(120),
      memorySize: 256,
      logGroup: configureLogGroup,
      environment: {
        TENANT_TABLE:                  tenantTable.tableName,
        PERSONA_API_KEY_SECRET_OCID:   personaApiKeySecretOcid,
        PERSONA_DOMAIN:                personaDomain,
        PERSONA_INQUIRY_TEMPLATE_ID:   personaInquiryTemplateId,
        EVENTBRIDGE_AWS_ACCOUNT_ID:    this.account,
        EVENTBRIDGE_AWS_REGION:        this.region,
        // Analytics pipeline sink (see ingestStack.ts) — used to wire each new
        // tenant's partner event bus to Firehose on provision.
        DELIVERY_STREAM_ARN:           deliveryStreamArn,
        EB_FIREHOSE_ROLE_ARN:          ebFirehoseRoleArn,
        // MCP / third-party federation config (see configure-tenant/index.ts).
        MCP_RESOURCE_BASE_URL:         mcpBaseUrl,
        CLAUDE_CIMD_URL:               claudeCimdUrl,
        CLAUDE_WEB_CIMD_URL:           claudeWebCimdUrl,
        VSCODE_CIMD_URL:               vscodeCimdUrl,
        COPILOT_CIMD_URL:              copilotCimdUrl,
        ZED_CIMD_URL:                  zedCimdUrl,
        CIAM_OIDC_DISCOVERY_URL:       ciamOidcDiscoveryUrl,
        CIAM_OIDC_CLIENT_ID:           ciamOidcClientId,
        CIAM_OIDC_CLIENT_SECRET_OCID:  ciamOidcClientSecretOcid,
        SES_SMTP_SSM_NAME:             '/dvly/auth0/ses-smtp',
        ...ociEnv,
      },
      layers: [ociSecretsLayer],
      bundling: { externalModules: ['@aws-sdk/*', 'dvly-oci-secrets'], minify: true },
    });

    // Wire each new tenant's Auth0 partner event bus to the analytics Firehose:
    // associate the pending partner event source and create the routing rule.
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:ListEventSources'],
      resources: ['*'],
    }));
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:CreateEventBus', 'events:DescribeEventBus'],
      resources: [
        `arn:aws:events:${this.region}:${this.account}:event-bus/aws.partner/auth0.com/*`,
      ],
    }));
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['events:PutRule', 'events:PutTargets', 'events:DescribeRule', 'events:EnableRule'],
      resources: [
        `arn:aws:events:${this.region}:${this.account}:rule/aws.partner/auth0.com/*`,
        `arn:aws:events:${this.region}:${this.account}:event-bus/aws.partner/auth0.com/*`,
      ],
    }));
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['iam:PassRole'],
      resources: [ebFirehoseRoleArn],
      conditions: { StringEquals: { 'iam:PassedToService': 'events.amazonaws.com' } },
    }));

    tenantTable.grantWriteData(configureFn);
    grantOciKeyRead(configureFn);
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ssm:GetParameter'],
      resources: [`arn:aws:ssm:${this.region}:${this.account}:parameter/dvly/auth0/ses-smtp`],
    }));
    configureFn.addToRolePolicy(new iam.PolicyStatement({
      actions: ['kms:Decrypt'],
      resources: [`arn:aws:kms:${this.region}:${this.account}:alias/aws/ssm`],
    }));

    new events.Rule(this, 'TenantProvisionedRule', {
      eventPattern: {
        source:     ['auth0.provisioner'],
        detailType: ['tenant.provisioned'],
      },
      targets: [new targets.LambdaFunction(configureFn)],
    });

    // MCP Lambda — exposes a tenant's Management API as MCP tools (via the
    // @auth0/auth0-mcp-server library) to the chatbot user who owns that tenant.
    const mcpLogGroup = new logs.LogGroup(this, 'McpLogGroup', {
      logGroupName: '/aws/lambda/auth0-tenant-mcp',
      retention: logs.RetentionDays.ONE_WEEK,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    const mcpFn = new NodejsFunction(this, 'TenantMcpFunction', {
      functionName: 'auth0-tenant-mcp',
      entry: path.join(__dirname, '../lambda/mcp-tenant/index.ts'),
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_22_X,
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      logGroup: mcpLogGroup,
      environment: {
        TENANT_TABLE: tenantTable.tableName,
        TRUSTED_PROXY_SUBS: trustedProxySubs,
        ...ociEnv,
      },
      layers: [ociSecretsLayer],
      // ESM output (not the default CJS) — @auth0/auth0-mcp-server's analytics
      // util uses createRequire(import.meta.url) to load its package.json;
      // esbuild's CJS shim for import.meta.url resolves to undefined, which
      // breaks that call. Real ESM output keeps import.meta.url valid.
      // The banner replaces esbuild's own broken `require` shim (which throws
      // "Dynamic require of ... is not supported" for CJS deps like `debug`
      // that call require('tty') at module load) with a real one.
      // @auth0/auth0-mcp-server is left out of the esbuild bundle entirely
      // (nodeModules, not externalModules) because its own package.json
      // version lookup does `require('../../package.json')` relative to its
      // *own file location* — flattening it into index.mjs breaks that
      // relative path. Installing it as a real node_modules package keeps
      // its internal directory layout (and that lookup) intact.
      bundling: {
        externalModules: ['@aws-sdk/*', 'dvly-oci-secrets'],
        nodeModules: ['@auth0/auth0-mcp-server'],
        minify: true,
        format: OutputFormat.ESM,
        banner: "import { createRequire as __cjsCompatRequire } from 'module'; const require = __cjsCompatRequire(import.meta.url);",
      },
    });

    tenantTable.grantReadData(mcpFn);
    grantOciKeyRead(mcpFn);
    mcpFn.addEnvironment('TRUSTED_ISSUERS', trustedIssuers);
    // Third-party calls are authorized against the assignment table.
    mcpFn.addEnvironment('TENANT_MAP_TABLE', tenantMappingTable.tableName);
    tenantMappingTable.grantReadData(mcpFn);

    // No Lambda authorizer on /mcp/{tenantId}: API Gateway authorizers return
    // their own bare 401 whenever the Authorization header is missing, which
    // pre-empts the RFC 9728 WWW-Authenticate/resource_metadata challenge that
    // OAuth discovery needs. The mcp-tenant Lambda verifies JWTs itself
    // (trusted issuers first, then the tenant's own Auth0 domain for
    // third-party clients) so a single endpoint serves both flows.

    // The provisioner reads the Teams key from OCI Vault and writes each
    // tenant's management_client credentials to OCI Vault too, so it only
    // needs the SSM-stored OCI signing key.
    grantOciKeyRead(provisionFn);

    const httpApi = new apigatewayv2.HttpApi(this, 'ReportingApi', {
      apiName: 'auth0-analytics-api',
      corsPreflight: {
        allowOrigins: corsOrigins,
        allowMethods: [apigatewayv2.CorsHttpMethod.GET, apigatewayv2.CorsHttpMethod.POST, apigatewayv2.CorsHttpMethod.OPTIONS],
        allowHeaders: ['Authorization', 'Content-Type', 'X-Auth0-Sub', 'X-Auth0-Email'],
        maxAge: cdk.Duration.hours(1),
      },
    });

    const integration = new integrations.HttpLambdaIntegration('ReportingIntegration', reportingFn);

    httpApi.addRoutes({
      path: '/reports/{proxy+}',
      methods: [apigatewayv2.HttpMethod.GET],
      integration,
      authorizer: lambdaAuthorizer,
    });

    // No Lambda authorizer on POST /tenants: the authorizer's tenant-mapping
    // check requires the user to already own a tenant, which blocks first-time
    // provisioning. The provision-tenant Lambda performs its own full JWT
    // verification (jwtVerify against TRUSTED_ISSUERS) and trusted-proxy
    // delegation checks, so the authorizer is redundant here.
    httpApi.addRoutes({
      path: '/tenants',
      methods: [apigatewayv2.HttpMethod.POST],
      integration: new integrations.HttpLambdaIntegration('TenantProvisionerIntegration', provisionFn),
    });

    httpApi.addRoutes({
      path: '/tenants/{tenantId}/status',
      methods: [apigatewayv2.HttpMethod.GET],
      integration: new integrations.HttpLambdaIntegration('TenantStatusIntegration', statusFn),
      authorizer: lambdaAuthorizer,
    });

    httpApi.addRoutes({
      path: '/tenants/{tenantId}/deactivate',
      methods: [apigatewayv2.HttpMethod.POST],
      integration: new integrations.HttpLambdaIntegration('TenantDeactivateIntegration', deactivateFn),
      authorizer: lambdaAuthorizer,
    });

    httpApi.addRoutes({
      path: '/tenants/{tenantId}/options',
      methods: [apigatewayv2.HttpMethod.POST],
      integration: new integrations.HttpLambdaIntegration('TenantOptionsIntegration', optionsFn),
      authorizer: lambdaAuthorizer,
    });

    const mcpIntegration = new integrations.HttpLambdaIntegration('TenantMcpIntegration', mcpFn);

    httpApi.addRoutes({
      path: '/mcp/{tenantId}',
      methods: [apigatewayv2.HttpMethod.POST],
      integration: mcpIntegration,
    });

    // Protected Resource Metadata (RFC 9728) — unauthenticated by design;
    // OAuth/CIMD clients fetch this before they have any credential.
    // Per the MCP spec's well-known URI convention, the resource path is
    // APPENDED after /.well-known/oauth-protected-resource (not nested under
    // the resource path) — e.g. a resource at /mcp/{tenantId} publishes its
    // metadata at /.well-known/oauth-protected-resource/mcp/{tenantId}.
    httpApi.addRoutes({
      path: '/.well-known/oauth-protected-resource/mcp/{tenantId}',
      methods: [apigatewayv2.HttpMethod.GET],
      integration: mcpIntegration,
    });

    // Public custom domain for the MCP server. The resource identifier baked
    // into each tenant's resource server is `${mcpBaseUrl}/mcp/{tenantId}`, so
    // this must be stable — changing it invalidates every tenant's resource server.
    const mcpHostedZone = route53.HostedZone.fromHostedZoneAttributes(this, 'McpHostedZone', {
      hostedZoneId: mcpHostedZoneId,
      zoneName:     mcpHostedZoneName,
    });

    const mcpCertificate = new acm.Certificate(this, 'McpCertificate', {
      domainName: mcpDomainName,
      validation: acm.CertificateValidation.fromDns(mcpHostedZone),
    });

    const mcpDomain = new apigatewayv2.DomainName(this, 'McpDomainName', {
      domainName:  mcpDomainName,
      certificate: mcpCertificate,
    });

    // Map the domain to the HttpApi's $default stage (all routes, incl. the
    // unauthenticated /.well-known/oauth-protected-resource path).
    new apigatewayv2.ApiMapping(this, 'McpApiMapping', {
      api:        httpApi,
      domainName: mcpDomain,
    });

    new route53.ARecord(this, 'McpDomainAliasRecord', {
      zone:       mcpHostedZone,
      recordName: mcpDomainName,
      target:     route53.RecordTarget.fromAlias(
        new route53Targets.ApiGatewayv2DomainProperties(mcpDomain.regionalDomainName, mcpDomain.regionalHostedZoneId),
      ),
    });

    mcpFn.addEnvironment('API_BASE_URL', mcpBaseUrl);

    new cdk.CfnOutput(this, 'McpResourceBaseUrl', {
      value:       mcpBaseUrl,
      description: 'Public base URL for the tenant MCP server (resource identifier prefix)',
      exportName:  'Auth0Analytics-McpResourceBaseUrl',
    });

    // Both first-party (chatbot) and third-party (agent) traffic use a single
    // endpoint: /mcp/{tenantId} through API Gateway. The authorizer lets
    // token-less requests through so the Lambda can emit the RFC 9728 401 +
    // WWW-Authenticate challenge that OAuth discovery depends on; real tokens
    // are still verified here (trusted issuers first, then the tenant's own
    // Auth0 domain for third-party clients).

    new cdk.CfnOutput(this, 'TenantProvisionerFunctionArn', {
      value: provisionFn.functionArn,
      exportName: 'Auth0Analytics-TenantProvisionerArn',
    });

    new cdk.CfnOutput(this, 'TenantConfigurerFunctionArn', {
      value: configureFn.functionArn,
      exportName: 'Auth0Analytics-TenantConfigurerArn',
    });

    new cdk.CfnOutput(this, 'TenantMcpFunctionArn', {
      value: mcpFn.functionArn,
      exportName: 'Auth0Analytics-TenantMcpArn',
    });

    new cdk.CfnOutput(this, 'ApiUrl', {
      value: httpApi.apiEndpoint,
      description: 'Base URL for Auth0 analytics reports API',
      exportName: 'Auth0Analytics-ApiUrl',
    });

    new cdk.CfnOutput(this, 'ReportingFunctionArn', {
      value: reportingFn.functionArn,
      exportName: 'Auth0Analytics-ReportingFunctionArn',
    });

    // Quick reference for integrating in your app
    new cdk.CfnOutput(this, 'SampleRegistrationsEndpoint', {
      value: `${httpApi.apiEndpoint}/reports/registrations?days=30`,
      description: 'Example: GET with Authorization: Bearer <auth0-jwt>',
    });
  }
}
