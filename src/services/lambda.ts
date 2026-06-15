import { AwsContext, LambdaPermission, LambdaResource, PolicyStatement } from '../types';

const READ_ACTIONS = [
  'lambda:GetFunction',
  'lambda:GetFunctionConfiguration',
  'lambda:ListVersionsByFunction',
  'lambda:ListAliases',
  'lambda:GetAlias',
  'lambda:GetPolicy',
  'lambda:ListTags',
];

const INVOKE_ACTIONS = ['lambda:Invoke*'];

function functionArns(context: AwsContext, names?: string[]): string[] {
  if (!names || names.length === 0) {
    return [`arn:aws:lambda:${context.region}:${context.accountId}:function:*`];
  }
  return names.map((n) => `arn:aws:lambda:${context.region}:${context.accountId}:function:${n}`);
}

export function generateLambdaStatements(
  permissions: LambdaPermission[],
  resource: LambdaResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const arns = functionArns(context, resource.functionNames);

  if (permissions.includes('manage')) {
    // Manage uses lambda:* scoped to the function ARN(s) to keep policy size down.
    statements.push({
      Sid: 'LambdaManage',
      Effect: 'Allow',
      Action: ['lambda:*'],
      Resource: arns,
    });
    // Manage is control-plane only: deny data-plane Invoke unless explicitly requested.
    if (!permissions.includes('invoke')) {
      statements.push({
        Sid: 'LambdaDenyInvoke',
        Effect: 'Deny',
        Action: ['lambda:Invoke*'],
        Resource: arns,
      });
    }
    return statements;
  }

  const actions = new Set<string>();
  if (permissions.includes('read')) READ_ACTIONS.forEach((a) => actions.add(a));
  if (permissions.includes('invoke')) INVOKE_ACTIONS.forEach((a) => actions.add(a));

  if (actions.size === 0) return statements;

  statements.push({
    Sid: 'LambdaAccess',
    Effect: 'Allow',
    Action: [...actions].sort(),
    Resource: arns,
  });
  return statements;
}
