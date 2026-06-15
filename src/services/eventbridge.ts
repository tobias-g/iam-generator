import {
  AwsContext,
  EventBridgePermission,
  EventBridgeResource,
  PolicyStatement,
} from '../types';

const READ_ACTIONS = [
  'events:DescribeEventBus',
  'events:DescribeRule',
  'events:ListTargetsByRule',
  'events:ListTagsForResource',
  'events:TestEventPattern',
];

const TRIGGER_ACTIONS = ['events:PutEvents'];

function eventBusArns(context: AwsContext, eventBuses?: string[]): string[] {
  if (!eventBuses || eventBuses.length === 0) {
    return [`arn:aws:events:${context.region}:${context.accountId}:event-bus/*`];
  }
  return eventBuses.map(
    (eventBus) =>
      `arn:aws:events:${context.region}:${context.accountId}:event-bus/${eventBus}`,
  );
}

function ruleArns(context: AwsContext, rules?: string[]): string[] {
  if (!rules || rules.length === 0) {
    return [`arn:aws:events:${context.region}:${context.accountId}:rule/*`];
  }

  return rules.map((rule) => {
    const normalizedRule = rule.replace(/^\/+/, '');
    return `arn:aws:events:${context.region}:${context.accountId}:rule/${normalizedRule}`;
  });
}

function scopedResources(
  eventBusResources: string[],
  ruleResources: string[],
): string[] {
  return [...eventBusResources, ...ruleResources];
}

export function generateEventBridgeStatements(
  permissions: EventBridgePermission[],
  resource: EventBridgeResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const hasExplicitBuses = Boolean(resource.eventBuses && resource.eventBuses.length > 0);
  const hasExplicitRules = Boolean(resource.rules && resource.rules.length > 0);

  // If rules are explicitly scoped and no buses are given, keep read/manage scoped
  // to rules only. This matches rule-provisioning workflows that don't need
  // event-bus permissions.
  const busesForReadManage = hasExplicitBuses
    ? eventBusArns(context, resource.eventBuses)
    : hasExplicitRules
      ? []
      : eventBusArns(context, resource.eventBuses);

  // Trigger always targets event-bus resources; default to wildcard bus when
  // callers did not provide explicit bus names.
  const busesForTrigger = eventBusArns(context, resource.eventBuses);
  const rules = ruleArns(context, resource.rules);
  const resources = scopedResources(busesForReadManage, rules);

  if (permissions.includes('manage')) {
    statements.push({
      Sid: 'EventBridgeManage',
      Effect: 'Allow',
      Action: ['events:*'],
      Resource: resources,
    });

    if (!permissions.includes('trigger')) {
      if (busesForReadManage.length > 0) {
        statements.push({
          Sid: 'EventBridgeDenyTrigger',
          Effect: 'Deny',
          Action: ['events:PutEvents'],
          Resource: busesForReadManage,
        });
      }
    }

    return statements;
  }

  if (permissions.includes('read')) {
    statements.push({
      Sid: 'EventBridgeRead',
      Effect: 'Allow',
      Action: READ_ACTIONS,
      Resource: resources,
    });
  }

  if (permissions.includes('trigger')) {
    statements.push({
      Sid: 'EventBridgeTrigger',
      Effect: 'Allow',
      Action: TRIGGER_ACTIONS,
      Resource: busesForTrigger,
    });
  }

  return statements;
}