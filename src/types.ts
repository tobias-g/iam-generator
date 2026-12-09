export type ServiceName = 's3' | 'sns' | 'lambda' | 'ecs' | 'ecr' | 'eventbridge' | 'elasticache' | 'kms' | 'logs';

export type S3Permission = 'read' | 'write' | 'manage';
export type SnsPermission = 'publish' | 'subscribe' | 'manage';
export type LambdaPermission = 'read' | 'invoke' | 'manage';
export type EcsPermission = never;
export type EcrPermission = never;
export type EventBridgePermission = 'read' | 'trigger' | 'manage';
export type ElastiCachePermission = 'read' | 'connect' | 'manage';
export type KmsPermission = 'read' | 'decrypt' | 'manage';
export type LogsPermission = 'read' | 'write' | 'manage';

export type Permission =
  | S3Permission
  | SnsPermission
  | LambdaPermission
  | EventBridgePermission
  | ElastiCachePermission
  | KmsPermission
  | LogsPermission;

export interface S3Resource {
  buckets?: string[];
  paths?: string[];
}

export interface SnsResource {
  topics?: string[];
}

export interface LambdaResource {
  functionNames?: string[];
}

export interface EcsResource {
  clusters?: string[];
  registries?: string[];
  loadBalancers?: string[];
  tasks?: string[];
  services?: string[];
}

export interface EcrResource {
  repositories?: string[];
}

export interface EventBridgeResource {
  eventBuses?: string[];
  rules?: string[];
}

export interface ElastiCacheResource {
  replicationGroups?: string[];
  /** Required for `connect` permission — specifies which ElastiCache IAM users may authenticate. */
  users?: string[];
}

export interface KmsResource {
  /** Key IDs (or full key ARNs). */
  keys?: string[];
  /** Alias names (with or without the `alias/` prefix); only used by `manage`. */
  aliases?: string[];
}

export interface LogsResource {
  /** CloudWatch log group names (or full log group ARNs). */
  logGroups?: string[];
}

export interface ServiceSelection {
  service: ServiceName;
  permissions: Permission[];
  resources:
    | S3Resource
    | SnsResource
    | LambdaResource
    | EcsResource
    | EcrResource
    | EventBridgeResource
    | ElastiCacheResource
    | KmsResource
    | LogsResource;
}

export interface AwsContext {
  region: string;
  accountId: string;
}

export interface PolicyStatement {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action: string[];
  Resource: string | string[];
}

export interface PolicyDocument {
  Version: '2012-10-17';
  Statement: PolicyStatement[];
}
