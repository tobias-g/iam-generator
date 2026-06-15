export type ServiceName = 's3' | 'sns' | 'lambda' | 'ecs' | 'eventbridge';

export type S3Permission = 'read' | 'write' | 'manage';
export type SnsPermission = 'publish' | 'subscribe' | 'manage';
export type LambdaPermission = 'read' | 'invoke' | 'manage';
export type EcsPermission = never;
export type EventBridgePermission = 'read' | 'trigger' | 'manage';

export type Permission =
  | S3Permission
  | SnsPermission
  | LambdaPermission
  | EventBridgePermission;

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

export interface EventBridgeResource {
  eventBuses?: string[];
  rules?: string[];
}

export interface ServiceSelection {
  service: ServiceName;
  permissions: Permission[];
  resources:
    | S3Resource
    | SnsResource
    | LambdaResource
    | EcsResource
    | EventBridgeResource;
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
