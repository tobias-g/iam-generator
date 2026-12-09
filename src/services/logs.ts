import { AwsContext, LogsPermission, LogsResource, PolicyStatement } from '../types';

const READ_ACTIONS = [
  'logs:Describe*',
  'logs:FilterLogEvents',
  'logs:Get*',
  'logs:List*',
  'logs:StartLiveTail',
  'logs:StartQuery',
];

const WRITE_ACTIONS = ['logs:CreateLogStream', 'logs:DescribeLogStreams', 'logs:PutLogEvents'];

// Data-plane actions that expose log contents; denied for manage unless `read` is also selected.
const DENIED_READ_ACTIONS = [
  'logs:FilterLogEvents',
  'logs:GetLogEvents',
  'logs:GetLogRecord',
  'logs:StartLiveTail',
  'logs:StartQuery',
];

// Log group ARNs differ from log stream ARNs (`log-group:X:log-stream:Y`), so
// both the group ARN and the `:*` form are needed to cover group- and stream-level actions.
function logGroupArns(context: AwsContext, groups?: string[]): string[] {
  const base = `arn:aws:logs:${context.region}:${context.accountId}:log-group`;
  if (!groups || groups.length === 0) return [`${base}:*`];
  return groups.flatMap((g) => {
    if (g.startsWith('arn:')) return [g.replace(/:\*$/, ''), g.replace(/:\*$/, '') + ':*'];
    return [`${base}:${g}`, `${base}:${g}:*`];
  });
}

export function generateLogsStatements(
  permissions: LogsPermission[],
  resource: LogsResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const arns = logGroupArns(context, resource.logGroups);

  if (permissions.includes('manage')) {
    statements.push({
      Sid: 'LogsManage',
      Effect: 'Allow',
      Action: ['logs:*'],
      Resource: arns,
    });
    // DescribeLogGroups does not support resource-level permissions.
    statements.push({
      Sid: 'LogsAccountLevel',
      Effect: 'Allow',
      Action: ['logs:DescribeLogGroups'],
      Resource: '*',
    });
    // Manage is control-plane only: deny reading/writing log data unless requested.
    if (!permissions.includes('read')) {
      statements.push({
        Sid: 'LogsDenyRead',
        Effect: 'Deny',
        Action: DENIED_READ_ACTIONS,
        Resource: arns,
      });
    }
    if (!permissions.includes('write')) {
      statements.push({
        Sid: 'LogsDenyWrite',
        Effect: 'Deny',
        Action: ['logs:PutLogEvents'],
        Resource: arns,
      });
    }
    return statements;
  }

  const actions = new Set<string>();
  if (permissions.includes('read')) READ_ACTIONS.forEach((a) => actions.add(a));
  if (permissions.includes('write')) WRITE_ACTIONS.forEach((a) => actions.add(a));

  if (actions.size === 0) return statements;

  statements.push({
    Sid: 'LogsAccess',
    Effect: 'Allow',
    Action: [...actions].sort(),
    Resource: arns,
  });

  if (permissions.includes('read')) {
    // DescribeLogGroups and Insights query results/cancellation need Resource "*".
    statements.push({
      Sid: 'LogsAccountLevel',
      Effect: 'Allow',
      Action: ['logs:DescribeLogGroups', 'logs:DescribeQueries', 'logs:GetQueryResults', 'logs:StopQuery'],
      Resource: '*',
    });
  }
  return statements;
}
