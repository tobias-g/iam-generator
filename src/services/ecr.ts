import { AwsContext, PolicyStatement } from '../types';

function repositoryArns(context: AwsContext, repositories?: string[]): string[] {
  const base = `arn:aws:ecr:${context.region}:${context.accountId}:repository`;
  if (!repositories || repositories.length === 0) return [`${base}/*`];
  return repositories.map((repository) => `${base}/${repository}`);
}

export function generateEcrStatements(
  repositories: string[] | undefined,
  context: AwsContext,
): PolicyStatement[] {
  return [
    {
      Sid: 'EcrManage',
      Effect: 'Allow',
      Action: ['ecr:*'],
      Resource: repositoryArns(context, repositories),
    },
    {
      Sid: 'EcrAccountLevel',
      Effect: 'Allow',
      Action: ['ecr:GetAuthorizationToken', 'ecr:DescribeRegistry'],
      Resource: '*',
    },
  ];
}
