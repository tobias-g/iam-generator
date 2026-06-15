import { AwsContext, PolicyStatement, SnsPermission, SnsResource } from '../types';

const PUBLISH_ACTIONS = ['sns:Publish'];

const SUBSCRIBE_ACTIONS = [
  'sns:Subscribe',
  'sns:Unsubscribe',
  'sns:ConfirmSubscription',
  'sns:ListSubscriptionsByTopic',
];

function topicArns(context: AwsContext, topics?: string[]): string[] {
  if (!topics || topics.length === 0) {
    return [`arn:aws:sns:${context.region}:${context.accountId}:*`];
  }
  return topics.map((t) => `arn:aws:sns:${context.region}:${context.accountId}:${t}`);
}

export function generateSnsStatements(
  permissions: SnsPermission[],
  resource: SnsResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const arns = topicArns(context, resource.topics);

  if (permissions.includes('manage')) {
    // Manage uses sns:* scoped to the topic ARN(s) to keep policy size down.
    statements.push({
      Sid: 'SnsManage',
      Effect: 'Allow',
      Action: ['sns:*'],
      Resource: arns,
    });
    // Manage is control-plane only: deny data-plane Publish unless explicitly requested.
    if (!permissions.includes('publish')) {
      statements.push({
        Sid: 'SnsDenyPublish',
        Effect: 'Deny',
        Action: ['sns:Publish'],
        Resource: arns,
      });
    }
    return statements;
  }

  const actions = new Set<string>();
  if (permissions.includes('publish')) PUBLISH_ACTIONS.forEach((a) => actions.add(a));
  if (permissions.includes('subscribe')) SUBSCRIBE_ACTIONS.forEach((a) => actions.add(a));

  if (actions.size === 0) return statements;

  statements.push({
    Sid: 'SnsAccess',
    Effect: 'Allow',
    Action: [...actions].sort(),
    Resource: arns,
  });
  return statements;
}
