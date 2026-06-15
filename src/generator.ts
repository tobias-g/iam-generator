import {
  AwsContext,
  EcsResource,
  EventBridgePermission,
  EventBridgeResource,
  LambdaPermission,
  LambdaResource,
  PolicyDocument,
  PolicyStatement,
  S3Permission,
  S3Resource,
  ServiceSelection,
  SnsPermission,
  SnsResource,
} from './types';
import { generateS3Statements } from './services/s3';
import { generateSnsStatements } from './services/sns';
import { generateLambdaStatements } from './services/lambda';
import { generateEcsStatements } from './services/ecs';
import { generateEventBridgeStatements } from './services/eventbridge';

export function generatePolicy(
  selections: ServiceSelection[],
  context: AwsContext,
): PolicyDocument {
  const statements: PolicyStatement[] = [];

  for (const selection of selections) {
    switch (selection.service) {
      case 's3':
        statements.push(
          ...generateS3Statements(
            selection.permissions as S3Permission[],
            selection.resources as S3Resource,
          ),
        );
        break;
      case 'sns':
        statements.push(
          ...generateSnsStatements(
            selection.permissions as SnsPermission[],
            selection.resources as SnsResource,
            context,
          ),
        );
        break;
      case 'lambda':
        statements.push(
          ...generateLambdaStatements(
            selection.permissions as LambdaPermission[],
            selection.resources as LambdaResource,
            context,
          ),
        );
        break;
      case 'ecs':
        statements.push(
          ...generateEcsStatements(selection.resources as EcsResource, context),
        );
        break;
      case 'eventbridge':
        statements.push(
          ...generateEventBridgeStatements(
            selection.permissions as EventBridgePermission[],
            selection.resources as EventBridgeResource,
            context,
          ),
        );
        break;
    }
  }

  return {
    Version: '2012-10-17',
    Statement: statements,
  };
}
