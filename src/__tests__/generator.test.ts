import { generatePolicy } from '../generator';

const CONTEXT = { region: 'eu-west-1', accountId: '111122223333' };

describe('generatePolicy', () => {
  it('builds an S3 read policy scoped to a bucket and prefix', () => {
    const policy = generatePolicy(
      [
        {
          service: 's3',
          permissions: ['read'],
          resources: { buckets: ['my-bucket'], paths: ['logs/*'] },
        },
      ],
      CONTEXT,
    );

    expect(policy.Version).toBe('2012-10-17');
    expect(policy.Statement).toHaveLength(2);

    const bucketStmt = policy.Statement.find((s) => s.Sid === 'S3BucketLevel');
    const objectStmt = policy.Statement.find((s) => s.Sid === 'S3ObjectLevel');

    expect(bucketStmt?.Resource).toEqual(['arn:aws:s3:::my-bucket']);
    expect(bucketStmt?.Action).toContain('s3:ListBucket');

    expect(objectStmt?.Resource).toEqual(['arn:aws:s3:::my-bucket/logs/*']);
    expect(objectStmt?.Action).toContain('s3:GetObject*');
  });

  it('uses region and account in SNS and Lambda ARNs', () => {
    const policy = generatePolicy(
      [
        { service: 'sns', permissions: ['publish'], resources: { topics: ['orders'] } },
        { service: 'lambda', permissions: ['invoke'], resources: { functionNames: ['worker'] } },
      ],
      CONTEXT,
    );

    const sns = policy.Statement.find((s) => s.Sid === 'SnsAccess');
    const lambda = policy.Statement.find((s) => s.Sid === 'LambdaAccess');

    expect(sns?.Resource).toEqual(['arn:aws:sns:eu-west-1:111122223333:orders']);
    expect(lambda?.Resource).toEqual(['arn:aws:lambda:eu-west-1:111122223333:function:worker']);
  });

  it('generates standalone ECR manage permissions scoped to repositories', () => {
    const policy = generatePolicy(
      [
        {
          service: 'ecr',
          permissions: [],
          resources: { repositories: ['orders', 'images'] },
        },
      ],
      CONTEXT,
    );

    expect(policy.Statement).toEqual([
      {
        Sid: 'EcrManage',
        Effect: 'Allow',
        Action: ['ecr:*'],
        Resource: [
          'arn:aws:ecr:eu-west-1:111122223333:repository/orders',
          'arn:aws:ecr:eu-west-1:111122223333:repository/images',
        ],
      },
      {
        Sid: 'EcrAccountLevel',
        Effect: 'Allow',
        Action: ['ecr:GetAuthorizationToken', 'ecr:DescribeRegistry'],
        Resource: '*',
      },
    ]);
  });

  it('S3 manage emits a compact s3:* statement plus ListAllMyBuckets', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['manage'], resources: { buckets: ['my-bucket'], paths: ['data/*'] } }],
      CONTEXT,
    );

    const manageStmt = policy.Statement.find((s) => s.Sid === 'S3Manage');
    const accountStmt = policy.Statement.find((s) => s.Sid === 'S3AccountLevel');

    expect(manageStmt?.Action).toEqual(['s3:*']);
    expect(manageStmt?.Resource).toEqual([
      'arn:aws:s3:::my-bucket',
      'arn:aws:s3:::my-bucket/data/*',
    ]);
    expect(accountStmt?.Action).toEqual(['s3:ListAllMyBuckets']);
    expect(accountStmt?.Resource).toBe('*');
  });

  it('adds an explicit Deny on s3:GetObject* when read is not requested', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['write'], resources: { buckets: ['my-bucket'], paths: ['in/*'] } }],
      CONTEXT,
    );

    const denyStmt = policy.Statement.find((s) => s.Sid === 'S3DenyObjectRead');
    expect(denyStmt).toBeDefined();
    expect(denyStmt?.Effect).toBe('Deny');
    expect(denyStmt?.Action).toEqual(['s3:GetObject*']);
    expect(denyStmt?.Resource).toEqual(['arn:aws:s3:::my-bucket/in/*']);
  });

  it('does not add the Deny when read is requested', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['read'], resources: { buckets: ['my-bucket'] } }],
      CONTEXT,
    );
    expect(policy.Statement.find((s) => s.Sid === 'S3DenyObjectRead')).toBeUndefined();
  });

  it('does not add the S3DenyObjectRead when manage is requested (manage uses its own data denies)', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['manage'], resources: { buckets: ['my-bucket'] } }],
      CONTEXT,
    );
    expect(policy.Statement.find((s) => s.Sid === 'S3DenyObjectRead')).toBeUndefined();
  });

  it('S3 manage alone denies both GetObject* and PutObject*', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['manage'], resources: { buckets: ['my-bucket'], paths: ['data/*'] } }],
      CONTEXT,
    );
    const deny = policy.Statement.find((s) => s.Sid === 'S3DenyObjectData');
    expect(deny?.Effect).toBe('Deny');
    expect(deny?.Action).toEqual(['s3:GetObject*', 's3:PutObject*', 's3:DeleteObject*']);
    expect(deny?.Resource).toEqual(['arn:aws:s3:::my-bucket/data/*']);
  });

  it('S3 manage + read only denies PutObject*', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['manage', 'read'], resources: { buckets: ['my-bucket'] } }],
      CONTEXT,
    );
    const deny = policy.Statement.find((s) => s.Sid === 'S3DenyObjectData');
    expect(deny?.Action).toEqual(['s3:PutObject*', 's3:DeleteObject*']);
  });

  it('S3 manage + read + write emits no data Deny', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['manage', 'read', 'write'], resources: { buckets: ['my-bucket'] } }],
      CONTEXT,
    );
    expect(policy.Statement.find((s) => s.Sid === 'S3DenyObjectData')).toBeUndefined();
  });

  it('SNS manage alone denies sns:Publish', () => {
    const policy = generatePolicy(
      [{ service: 'sns', permissions: ['manage'], resources: { topics: ['orders'] } }],
      CONTEXT,
    );
    const deny = policy.Statement.find((s) => s.Sid === 'SnsDenyPublish');
    expect(deny?.Action).toEqual(['sns:Publish']);
    expect(deny?.Resource).toEqual(['arn:aws:sns:eu-west-1:111122223333:orders']);
  });

  it('SNS manage + publish emits no Deny', () => {
    const policy = generatePolicy(
      [{ service: 'sns', permissions: ['manage', 'publish'], resources: { topics: ['orders'] } }],
      CONTEXT,
    );
    expect(policy.Statement.find((s) => s.Sid === 'SnsDenyPublish')).toBeUndefined();
  });

  it('Lambda manage alone denies lambda:Invoke*', () => {
    const policy = generatePolicy(
      [{ service: 'lambda', permissions: ['manage'], resources: { functionNames: ['worker'] } }],
      CONTEXT,
    );
    const deny = policy.Statement.find((s) => s.Sid === 'LambdaDenyInvoke');
    expect(deny?.Action).toEqual(['lambda:Invoke*']);
    expect(deny?.Resource).toEqual(['arn:aws:lambda:eu-west-1:111122223333:function:worker']);
  });

  it('Lambda manage + invoke emits no Deny', () => {
    const policy = generatePolicy(
      [{ service: 'lambda', permissions: ['manage', 'invoke'], resources: { functionNames: ['worker'] } }],
      CONTEXT,
    );
    expect(policy.Statement.find((s) => s.Sid === 'LambdaDenyInvoke')).toBeUndefined();
  });

  it('S3 write uses object-action wildcards', () => {
    const policy = generatePolicy(
      [{ service: 's3', permissions: ['write'], resources: { buckets: ['my-bucket'] } }],
      CONTEXT,
    );
    const objectStmt = policy.Statement.find((s) => s.Sid === 'S3ObjectLevel');
    expect(objectStmt?.Action).toEqual([
      's3:AbortMultipartUpload',
      's3:DeleteObject*',
      's3:PutObject*',
    ]);
  });

  it('S3 read across multiple buckets and paths emits cross-product object ARNs', () => {
    const policy = generatePolicy(
      [
        {
          service: 's3',
          permissions: ['read'],
          resources: { buckets: ['foo', 'bar'], paths: ['baz/*', 'qux/*'] },
        },
      ],
      CONTEXT,
    );
    const bucketStmt = policy.Statement.find((s) => s.Sid === 'S3BucketLevel');
    const objectStmt = policy.Statement.find((s) => s.Sid === 'S3ObjectLevel');

    expect(bucketStmt?.Resource).toEqual(['arn:aws:s3:::foo', 'arn:aws:s3:::bar']);
    expect(objectStmt?.Resource).toEqual([
      'arn:aws:s3:::foo/baz/*',
      'arn:aws:s3:::foo/qux/*',
      'arn:aws:s3:::bar/baz/*',
      'arn:aws:s3:::bar/qux/*',
    ]);
  });

  it('SNS publish across multiple topics emits one statement with all topic ARNs', () => {
    const policy = generatePolicy(
      [{ service: 'sns', permissions: ['publish'], resources: { topics: ['orders', 'alerts'] } }],
      CONTEXT,
    );
    const stmt = policy.Statement.find((s) => s.Sid === 'SnsAccess');
    expect(stmt?.Resource).toEqual([
      'arn:aws:sns:eu-west-1:111122223333:orders',
      'arn:aws:sns:eu-west-1:111122223333:alerts',
    ]);
  });

  it('Lambda invoke across multiple functions emits all function ARNs', () => {
    const policy = generatePolicy(
      [{ service: 'lambda', permissions: ['invoke'], resources: { functionNames: ['a', 'b'] } }],
      CONTEXT,
    );
    const stmt = policy.Statement.find((s) => s.Sid === 'LambdaAccess');
    expect(stmt?.Resource).toEqual([
      'arn:aws:lambda:eu-west-1:111122223333:function:a',
      'arn:aws:lambda:eu-west-1:111122223333:function:b',
    ]);
  });

  it('EventBridge read + trigger uses region and account in bus and rule ARNs', () => {
    const policy = generatePolicy(
      [
        {
          service: 'eventbridge',
          permissions: ['read', 'trigger'],
          resources: {
            eventBuses: ['orders'],
            rules: ['nightly-sync'],
          },
        },
      ],
      CONTEXT,
    );

    const readStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeRead');
    const triggerStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeTrigger');

    expect(readStmt?.Action).toEqual([
      'events:DescribeEventBus',
      'events:DescribeRule',
      'events:ListTargetsByRule',
      'events:ListTagsForResource',
      'events:TestEventPattern',
    ]);
    expect(readStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:event-bus/orders',
      'arn:aws:events:eu-west-1:111122223333:rule/nightly-sync',
    ]);
    expect(triggerStmt?.Action).toEqual(['events:PutEvents']);
    expect(triggerStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:event-bus/orders',
    ]);
  });

  it('EventBridge manage alone denies events:PutEvents', () => {
    const policy = generatePolicy(
      [
        {
          service: 'eventbridge',
          permissions: ['manage'],
          resources: { eventBuses: ['orders'], rules: ['nightly-sync'] },
        },
      ],
      CONTEXT,
    );

    const manageStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeManage');
    const denyStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeDenyTrigger');

    expect(manageStmt?.Action).toEqual(['events:*']);
    expect(manageStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:event-bus/orders',
      'arn:aws:events:eu-west-1:111122223333:rule/nightly-sync',
    ]);
    expect(denyStmt?.Action).toEqual(['events:PutEvents']);
    expect(denyStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:event-bus/orders',
    ]);
  });

  it('EventBridge manage + trigger emits no deny', () => {
    const policy = generatePolicy(
      [
        {
          service: 'eventbridge',
          permissions: ['manage', 'trigger'],
          resources: { eventBuses: ['orders'] },
        },
      ],
      CONTEXT,
    );

    expect(policy.Statement.find((s) => s.Sid === 'EventBridgeDenyTrigger')).toBeUndefined();
  });

  it('EventBridge read with only rules omits event-bus ARNs', () => {
    const policy = generatePolicy(
      [
        {
          service: 'eventbridge',
          permissions: ['read'],
          resources: { rules: ['orders-bus/nightly-sync'] },
        },
      ],
      CONTEXT,
    );

    const readStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeRead');
    expect(readStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:rule/orders-bus/nightly-sync',
    ]);
  });

  it('EventBridge manage with only rules omits bus scope and trigger deny', () => {
    const policy = generatePolicy(
      [
        {
          service: 'eventbridge',
          permissions: ['manage'],
          resources: { rules: ['orders-bus/nightly-sync'] },
        },
      ],
      CONTEXT,
    );

    const manageStmt = policy.Statement.find((s) => s.Sid === 'EventBridgeManage');
    expect(manageStmt?.Resource).toEqual([
      'arn:aws:events:eu-west-1:111122223333:rule/orders-bus/nightly-sync',
    ]);
    expect(policy.Statement.find((s) => s.Sid === 'EventBridgeDenyTrigger')).toBeUndefined();
  });

  it('ECS manage emits ECS + ECR + ELB statements scoped to the named resources', () => {
    const policy = generatePolicy(
      [
        {
          service: 'ecs',
          permissions: [],
          resources: {
            clusters: ['web', 'api'],
            registries: ['app-image'],
            loadBalancers: ['app/web-alb/abc123'],
            tasks: ['web-task'],
            services: ['web-svc'],
          },
        },
      ],
      CONTEXT,
    );

    const ecs = policy.Statement.find((s) => s.Sid === 'EcsManage');
    expect(ecs?.Action).toEqual(['ecs:*']);
    expect(ecs?.Resource).toEqual([
      'arn:aws:ecs:eu-west-1:111122223333:cluster/web',
      'arn:aws:ecs:eu-west-1:111122223333:cluster/api',
      'arn:aws:ecs:eu-west-1:111122223333:service/web/web-svc',
      'arn:aws:ecs:eu-west-1:111122223333:service/api/web-svc',
      'arn:aws:ecs:eu-west-1:111122223333:task-definition/web-task:*',
    ]);

    const ecsAccount = policy.Statement.find((s) => s.Sid === 'EcsAccountLevel');
    expect(ecsAccount?.Resource).toBe('*');

    const ecr = policy.Statement.find((s) => s.Sid === 'EcrManage');
    expect(ecr?.Action).toEqual(['ecr:*']);
    expect(ecr?.Resource).toEqual([
      'arn:aws:ecr:eu-west-1:111122223333:repository/app-image',
    ]);

    const ecrAccount = policy.Statement.find((s) => s.Sid === 'EcrAccountLevel');
    expect(ecrAccount?.Action).toContain('ecr:GetAuthorizationToken');
    expect(ecrAccount?.Resource).toBe('*');

    const elb = policy.Statement.find((s) => s.Sid === 'ElbManage');
    expect(elb?.Action).toEqual(['elasticloadbalancing:*']);
    expect(elb?.Resource).toEqual([
      'arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/app/web-alb/abc123',
    ]);
  });

  it('ECS with no resources falls back to wildcard ARNs per service', () => {
    const policy = generatePolicy(
      [{ service: 'ecs', permissions: [], resources: {} }],
      CONTEXT,
    );

    expect(policy.Statement.find((s) => s.Sid === 'EcsManage')?.Resource).toEqual([
      'arn:aws:ecs:eu-west-1:111122223333:cluster/*',
      'arn:aws:ecs:eu-west-1:111122223333:service/*/*',
      'arn:aws:ecs:eu-west-1:111122223333:task-definition/*',
    ]);
    expect(policy.Statement.find((s) => s.Sid === 'EcrManage')?.Resource).toEqual([
      'arn:aws:ecr:eu-west-1:111122223333:repository/*',
    ]);
    expect(policy.Statement.find((s) => s.Sid === 'ElbManage')?.Resource).toEqual([
      'arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/*',
    ]);
  });

  it('ElastiCache read emits a single statement scoped to Resource: "*"', () => {
    const policy = generatePolicy(
      [{ service: 'elasticache', permissions: ['read'], resources: {} }],
      CONTEXT,
    );

    const stmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheRead');
    expect(stmt?.Effect).toBe('Allow');
    expect(stmt?.Resource).toBe('*');
    expect(stmt?.Action).toContain('elasticache:DescribeReplicationGroups');
    expect(stmt?.Action).toContain('elasticache:ListTagsForResource');
  });

  it('ElastiCache connect scopes to named replication groups and users', () => {
    const policy = generatePolicy(
      [
        {
          service: 'elasticache',
          permissions: ['connect'],
          resources: { replicationGroups: ['my-cluster'], users: ['app-user'] },
        },
      ],
      CONTEXT,
    );

    const stmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheConnect');
    expect(stmt?.Action).toEqual(['elasticache:Connect']);
    expect(stmt?.Resource).toEqual([
      'arn:aws:elasticache:eu-west-1:111122223333:replicationgroup:my-cluster',
      'arn:aws:elasticache:eu-west-1:111122223333:user:app-user',
    ]);
  });

  it('ElastiCache connect falls back to wildcard ARNs when no resources given', () => {
    const policy = generatePolicy(
      [{ service: 'elasticache', permissions: ['connect'], resources: {} }],
      CONTEXT,
    );

    const stmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheConnect');
    expect(stmt?.Resource).toEqual([
      'arn:aws:elasticache:eu-west-1:111122223333:replicationgroup:*',
      'arn:aws:elasticache:eu-west-1:111122223333:user:*',
    ]);
  });

  it('ElastiCache manage emits elasticache:* on replication group ARNs plus account-level Describe*/List*', () => {
    const policy = generatePolicy(
      [
        {
          service: 'elasticache',
          permissions: ['manage'],
          resources: { replicationGroups: ['my-cluster'] },
        },
      ],
      CONTEXT,
    );

    const manageStmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheManage');
    expect(manageStmt?.Action).toEqual(['elasticache:*']);
    expect(manageStmt?.Resource).toEqual([
      'arn:aws:elasticache:eu-west-1:111122223333:replicationgroup:my-cluster',
    ]);

    const accountStmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheAccountLevel');
    expect(accountStmt?.Action).toEqual(['elasticache:Describe*', 'elasticache:List*']);
    expect(accountStmt?.Resource).toBe('*');
  });

  it('ElastiCache manage with no resources falls back to wildcard replication group ARN', () => {
    const policy = generatePolicy(
      [{ service: 'elasticache', permissions: ['manage'], resources: {} }],
      CONTEXT,
    );

    const manageStmt = policy.Statement.find((s) => s.Sid === 'ElastiCacheManage');
    expect(manageStmt?.Resource).toEqual([
      'arn:aws:elasticache:eu-west-1:111122223333:replicationgroup:*',
    ]);
  });

  it('ElastiCache read + connect emits both statements', () => {
    const policy = generatePolicy(
      [
        {
          service: 'elasticache',
          permissions: ['read', 'connect'],
          resources: { replicationGroups: ['my-cluster'], users: ['app-user'] },
        },
      ],
      CONTEXT,
    );

    expect(policy.Statement.find((s) => s.Sid === 'ElastiCacheRead')).toBeDefined();
    expect(policy.Statement.find((s) => s.Sid === 'ElastiCacheConnect')).toBeDefined();
  });

  it('KMS read grants metadata actions only, never Decrypt', () => {
    const policy = generatePolicy(
      [{ service: 'kms', permissions: ['read'], resources: { keys: ['abc-123'] } }],
      CONTEXT,
    );

    const access = policy.Statement.find((s) => s.Sid === 'KmsAccess');
    expect(access?.Resource).toEqual(['arn:aws:kms:eu-west-1:111122223333:key/abc-123']);
    expect(access?.Action).toContain('kms:DescribeKey');
    expect(access?.Action).not.toContain('kms:Decrypt');
    expect(policy.Statement.find((s) => s.Sid === 'KmsAccountLevel')?.Resource).toBe('*');
  });

  it('KMS decrypt grants Decrypt on the named keys and falls back to key/*', () => {
    const named = generatePolicy(
      [{ service: 'kms', permissions: ['decrypt'], resources: { keys: ['abc-123'] } }],
      CONTEXT,
    );
    expect(named.Statement).toHaveLength(1);
    expect(named.Statement[0].Action).toEqual(['kms:DescribeKey', 'kms:Decrypt'].sort());

    const all = generatePolicy(
      [{ service: 'kms', permissions: ['decrypt'], resources: {} }],
      CONTEXT,
    );
    expect(all.Statement[0].Resource).toEqual(['arn:aws:kms:eu-west-1:111122223333:key/*']);
  });

  it('KMS manage alone denies Decrypt/ReEncrypt* and scopes aliases', () => {
    const policy = generatePolicy(
      [
        {
          service: 'kms',
          permissions: ['manage'],
          resources: { keys: ['abc-123'], aliases: ['alias/my-key'] },
        },
      ],
      CONTEXT,
    );

    expect(policy.Statement.find((s) => s.Sid === 'KmsManage')?.Resource).toEqual([
      'arn:aws:kms:eu-west-1:111122223333:key/abc-123',
      'arn:aws:kms:eu-west-1:111122223333:alias/my-key',
    ]);
    const deny = policy.Statement.find((s) => s.Sid === 'KmsDenyDecrypt');
    expect(deny?.Effect).toBe('Deny');
    expect(deny?.Action).toEqual(['kms:Decrypt', 'kms:ReEncrypt*']);
  });

  it('KMS manage + decrypt emits no Deny', () => {
    const policy = generatePolicy(
      [{ service: 'kms', permissions: ['manage', 'decrypt'], resources: {} }],
      CONTEXT,
    );
    expect(policy.Statement.some((s) => s.Effect === 'Deny')).toBe(false);
  });

  it('Logs read scopes to group and stream ARNs and never grants PutLogEvents', () => {
    const policy = generatePolicy(
      [{ service: 'logs', permissions: ['read'], resources: { logGroups: ['/app/api'] } }],
      CONTEXT,
    );

    const access = policy.Statement.find((s) => s.Sid === 'LogsAccess');
    expect(access?.Resource).toEqual([
      'arn:aws:logs:eu-west-1:111122223333:log-group:/app/api',
      'arn:aws:logs:eu-west-1:111122223333:log-group:/app/api:*',
    ]);
    expect(access?.Action).not.toContain('logs:PutLogEvents');
    expect(policy.Statement.find((s) => s.Sid === 'LogsAccountLevel')?.Resource).toBe('*');
  });

  it('Logs write grants PutLogEvents but no read actions, falling back to all log groups', () => {
    const policy = generatePolicy(
      [{ service: 'logs', permissions: ['write'], resources: {} }],
      CONTEXT,
    );

    expect(policy.Statement).toHaveLength(1);
    expect(policy.Statement[0].Action).toContain('logs:PutLogEvents');
    expect(policy.Statement[0].Action).not.toContain('logs:GetLogEvents');
    expect(policy.Statement[0].Resource).toEqual([
      'arn:aws:logs:eu-west-1:111122223333:log-group:*',
    ]);
  });

  it('Logs manage alone denies reading and writing log data', () => {
    const policy = generatePolicy(
      [{ service: 'logs', permissions: ['manage'], resources: { logGroups: ['/app/api'] } }],
      CONTEXT,
    );

    expect(policy.Statement.find((s) => s.Sid === 'LogsManage')?.Action).toEqual(['logs:*']);
    expect(policy.Statement.find((s) => s.Sid === 'LogsDenyRead')?.Action).toContain(
      'logs:GetLogEvents',
    );
    expect(policy.Statement.find((s) => s.Sid === 'LogsDenyWrite')?.Action).toEqual([
      'logs:PutLogEvents',
    ]);
  });

  it('Logs manage + read + write emits no Deny', () => {
    const policy = generatePolicy(
      [{ service: 'logs', permissions: ['manage', 'read', 'write'], resources: {} }],
      CONTEXT,
    );
    expect(policy.Statement.some((s) => s.Effect === 'Deny')).toBe(false);
  });
});
