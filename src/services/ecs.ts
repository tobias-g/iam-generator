import { AwsContext, EcsResource, PolicyStatement } from '../types';

function ecsArns(context: AwsContext, kind: string, names?: string[]): string[] {
  const base = `arn:aws:ecs:${context.region}:${context.accountId}:${kind}`;
  if (!names || names.length === 0) return [`${base}/*`];
  return names.map((n) => `${base}/${n}`);
}

function ecsServiceArns(
  context: AwsContext,
  clusters?: string[],
  services?: string[],
): string[] {
  const base = `arn:aws:ecs:${context.region}:${context.accountId}:service`;
  const cs = clusters && clusters.length > 0 ? clusters : ['*'];
  const ss = services && services.length > 0 ? services : ['*'];
  const arns: string[] = [];
  for (const c of cs) {
    for (const s of ss) {
      arns.push(`${base}/${c}/${s}`);
    }
  }
  return arns;
}

function taskDefinitionArns(context: AwsContext, tasks?: string[]): string[] {
  const base = `arn:aws:ecs:${context.region}:${context.accountId}:task-definition`;
  if (!tasks || tasks.length === 0) return [`${base}/*`];
  return tasks.map((t) => `${base}/${t}:*`);
}

function ecrArns(context: AwsContext, registries?: string[]): string[] {
  const base = `arn:aws:ecr:${context.region}:${context.accountId}:repository`;
  if (!registries || registries.length === 0) return [`${base}/*`];
  return registries.map((r) => `${base}/${r}`);
}

function loadBalancerArns(context: AwsContext, loadBalancers?: string[]): string[] {
  const base = `arn:aws:elasticloadbalancing:${context.region}:${context.accountId}:loadbalancer`;
  if (!loadBalancers || loadBalancers.length === 0) return [`${base}/*`];
  return loadBalancers.map((lb) => `${base}/${lb}`);
}

export function generateEcsStatements(
  resource: EcsResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];

  const ecsResources = [
    ...ecsArns(context, 'cluster', resource.clusters),
    ...ecsServiceArns(context, resource.clusters, resource.services),
    ...taskDefinitionArns(context, resource.tasks),
  ];

  statements.push({
    Sid: 'EcsManage',
    Effect: 'Allow',
    Action: ['ecs:*'],
    Resource: ecsResources,
  });

  // Account-level discovery actions that don't accept a resource ARN.
  statements.push({
    Sid: 'EcsAccountLevel',
    Effect: 'Allow',
    Action: ['ecs:List*', 'ecs:Describe*'],
    Resource: '*',
  });

  statements.push({
    Sid: 'EcrManage',
    Effect: 'Allow',
    Action: ['ecr:*'],
    Resource: ecrArns(context, resource.registries),
  });

  // ECR auth + discovery require '*'.
  statements.push({
    Sid: 'EcrAccountLevel',
    Effect: 'Allow',
    Action: ['ecr:GetAuthorizationToken', 'ecr:DescribeRegistry'],
    Resource: '*',
  });

  statements.push({
    Sid: 'ElbManage',
    Effect: 'Allow',
    Action: ['elasticloadbalancing:*'],
    Resource: loadBalancerArns(context, resource.loadBalancers),
  });

  return statements;
}
