import {
  AwsContext,
  ElastiCachePermission,
  ElastiCacheResource,
  PolicyStatement,
} from '../types';

// Most elasticache:Describe* / List* actions do not support resource-level
// permissions and must target Resource: "*".
const READ_ACTIONS = [
  'elasticache:DescribeCacheClusters',
  'elasticache:DescribeCacheParameterGroups',
  'elasticache:DescribeCacheParameters',
  'elasticache:DescribeCacheSubnetGroups',
  'elasticache:DescribeEvents',
  'elasticache:DescribeReplicationGroups',
  'elasticache:ListAllowedNodeTypeModifications',
  'elasticache:ListTagsForResource',
];

function replicationGroupArns(context: AwsContext, groups?: string[]): string[] {
  const base = `arn:aws:elasticache:${context.region}:${context.accountId}:replicationgroup`;
  if (!groups || groups.length === 0) return [`${base}:*`];
  return groups.map((g) => `${base}:${g}`);
}

function userArns(context: AwsContext, users?: string[]): string[] {
  const base = `arn:aws:elasticache:${context.region}:${context.accountId}:user`;
  if (!users || users.length === 0) return [`${base}:*`];
  return users.map((u) => `${base}:${u}`);
}

export function generateElastiCacheStatements(
  permissions: ElastiCachePermission[],
  resource: ElastiCacheResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];

  if (permissions.includes('manage')) {
    const rgArns = replicationGroupArns(context, resource.replicationGroups);
    statements.push({
      Sid: 'ElastiCacheManage',
      Effect: 'Allow',
      Action: ['elasticache:*'],
      Resource: rgArns,
    });
    // Describe*/List* actions require Resource: "*" — emit a separate scoped statement.
    statements.push({
      Sid: 'ElastiCacheAccountLevel',
      Effect: 'Allow',
      Action: ['elasticache:Describe*', 'elasticache:List*'],
      Resource: '*',
    });
    return statements;
  }

  if (permissions.includes('read')) {
    statements.push({
      Sid: 'ElastiCacheRead',
      Effect: 'Allow',
      Action: READ_ACTIONS,
      Resource: '*',
    });
  }

  // elasticache:Connect provides IAM-based authentication for Redis 7.0+ clusters.
  // It does not grant Redis data-plane access (GET/SET/etc.) — those commands run
  // over the Redis protocol after a successful connection.
  if (permissions.includes('connect')) {
    const rgArns = replicationGroupArns(context, resource.replicationGroups);
    const uArns = userArns(context, resource.users);
    statements.push({
      Sid: 'ElastiCacheConnect',
      Effect: 'Allow',
      Action: ['elasticache:Connect'],
      Resource: [...rgArns, ...uArns],
    });
  }

  return statements;
}
