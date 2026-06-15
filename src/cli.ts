#!/usr/bin/env node
import * as dotenv from 'dotenv';
import inquirer from 'inquirer';
import { generatePolicy } from './generator';
import {
  AwsContext,
  EventBridgePermission,
  LambdaPermission,
  Permission,
  S3Permission,
  ServiceName,
  ServiceSelection,
  SnsPermission,
} from './types';

dotenv.config();

const PERMISSION_CHOICES: Record<ServiceName, readonly Permission[]> = {
  s3: ['read', 'write', 'manage'] as S3Permission[],
  sns: ['publish', 'subscribe', 'manage'] as SnsPermission[],
  lambda: ['read', 'invoke', 'manage'] as LambdaPermission[],
  ecs: [] as Permission[],
  eventbridge: ['read', 'trigger', 'manage'] as EventBridgePermission[],
};

async function promptServices(): Promise<ServiceName[]> {
  const { services } = await inquirer.prompt<{ services: ServiceName[] }>([
    {
      type: 'checkbox',
      name: 'services',
      message: 'Which AWS services do you need permissions for?',
      choices: [
        { name: 'S3', value: 's3' },
        { name: 'SNS', value: 'sns' },
        { name: 'Lambda', value: 'lambda' },
        { name: 'ECS (manage-only: ECS + ECR + ELB)', value: 'ecs' },
        { name: 'EventBridge', value: 'eventbridge' },
      ],
      validate: (answer) => (answer.length > 0 ? true : 'Pick at least one service.'),
    },
  ]);
  return services;
}

async function promptPermissions(service: ServiceName): Promise<Permission[]> {
  const { permissions } = await inquirer.prompt<{ permissions: Permission[] }>([
    {
      type: 'checkbox',
      name: 'permissions',
      message: `Select permissions for ${service.toUpperCase()}:`,
      choices: PERMISSION_CHOICES[service].map((p) => ({ name: p, value: p })),
      validate: (answer) => (answer.length > 0 ? true : 'Pick at least one permission.'),
    },
  ]);
  return permissions;
}

function splitCsv(value: string): string[] | undefined {
  const parts = value
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  return parts.length > 0 ? parts : undefined;
}

async function promptResources(service: ServiceName): Promise<ServiceSelection['resources']> {
  switch (service) {
    case 's3': {
      const answers = await inquirer.prompt<{ buckets: string; paths: string }>([
        {
          type: 'input',
          name: 'buckets',
          message: 'S3 bucket name(s), comma-separated (leave blank for all buckets):',
        },
        {
          type: 'input',
          name: 'paths',
          message:
            'S3 object key(s)/prefix(es), comma-separated, used as-is (include your own wildcard e.g. "logs/*"; blank = all objects):',
        },
      ]);
      return {
        buckets: splitCsv(answers.buckets),
        paths: splitCsv(answers.paths),
      };
    }
    case 'sns': {
      const answers = await inquirer.prompt<{ topics: string }>([
        {
          type: 'input',
          name: 'topics',
          message: 'SNS topic name(s), comma-separated (leave blank for all topics):',
        },
      ]);
      return { topics: splitCsv(answers.topics) };
    }
    case 'lambda': {
      const answers = await inquirer.prompt<{ functionNames: string }>([
        {
          type: 'input',
          name: 'functionNames',
          message: 'Lambda function name(s), comma-separated (leave blank for all functions):',
        },
      ]);
      return { functionNames: splitCsv(answers.functionNames) };
    }
    case 'ecs': {
      const answers = await inquirer.prompt<{
        clusters: string;
        registries: string;
        loadBalancers: string;
        tasks: string;
        services: string;
      }>([
        {
          type: 'input',
          name: 'clusters',
          message: 'ECS cluster name(s), comma-separated (blank = all):',
        },
        {
          type: 'input',
          name: 'registries',
          message: 'ECR registry/repository name(s), comma-separated (blank = all):',
        },
        {
          type: 'input',
          name: 'loadBalancers',
          message: 'Load balancer name(s), comma-separated (blank = all):',
        },
        {
          type: 'input',
          name: 'tasks',
          message: 'ECS task (task-definition family) name(s), comma-separated (blank = all):',
        },
        {
          type: 'input',
          name: 'services',
          message: 'ECS service name(s), comma-separated (blank = all):',
        },
      ]);
      return {
        clusters: splitCsv(answers.clusters),
        registries: splitCsv(answers.registries),
        loadBalancers: splitCsv(answers.loadBalancers),
        tasks: splitCsv(answers.tasks),
        services: splitCsv(answers.services),
      };
    }
    case 'eventbridge': {
      const answers = await inquirer.prompt<{
        eventBuses: string;
        rules: string;
      }>([
        {
          type: 'input',
          name: 'eventBuses',
          message: 'EventBridge event bus name(s), comma-separated (blank = all):',
        },
        {
          type: 'input',
          name: 'rules',
          message:
            'EventBridge rule name(s) or bus-qualified rule path(s), comma-separated (blank = all):',
        },
      ]);
      return {
        eventBuses: splitCsv(answers.eventBuses),
        rules: splitCsv(answers.rules),
      };
    }
  }
}

async function promptAwsContext(): Promise<AwsContext> {
  const envRegion = process.env.AWS_REGION?.trim();
  const envAccountId = process.env.AWS_ACCOUNT_ID?.trim();

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const questions: any[] = [];
  if (!envRegion) {
    questions.push({
      type: 'input',
      name: 'region',
      message: 'AWS region (e.g. eu-west-1):',
      validate: (v: string) => (v.trim() ? true : 'Region is required.'),
    });
  }
  if (!envAccountId) {
    questions.push({
      type: 'input',
      name: 'accountId',
      message: 'AWS account ID (12 digits):',
      validate: (v: string) =>
        /^\d{12}$/.test(v.trim()) ? true : 'Account ID must be 12 digits.',
    });
  }

  const answers = questions.length
    ? await inquirer.prompt<{ region?: string; accountId?: string }>(questions)
    : {};

  return {
    region: (envRegion ?? answers.region ?? '').trim(),
    accountId: (envAccountId ?? answers.accountId ?? '').trim(),
  };
}

async function main(): Promise<void> {
  const context = await promptAwsContext();
  const services = await promptServices();
  const selections: ServiceSelection[] = [];

  for (const service of services) {
    const permissions =
      PERMISSION_CHOICES[service].length > 0 ? await promptPermissions(service) : [];
    const resources = await promptResources(service);
    selections.push({ service, permissions, resources });
  }

  const policy = generatePolicy(selections, context);
  console.log('\nGenerated IAM policy:\n');
  console.log(JSON.stringify(policy, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
