import { PolicyStatement, S3Permission, S3Resource } from '../types';

const READ_ACTIONS = [
  's3:GetObject*',
  's3:ListBucket',
  's3:ListBucketVersions',
  's3:GetBucketLocation',
];

const WRITE_ACTIONS = [
  's3:PutObject*',
  's3:DeleteObject*',
  's3:AbortMultipartUpload',
];

function bucketArns(buckets?: string[]): string[] {
  if (!buckets || buckets.length === 0) return ['arn:aws:s3:::*'];
  return buckets.map((b) => `arn:aws:s3:::${b}`);
}

function objectArns(buckets?: string[], paths?: string[]): string[] {
  if (!buckets || buckets.length === 0) return ['arn:aws:s3:::*'];
  const cleanedPaths =
    paths && paths.length > 0 ? paths.map((p) => p.replace(/^\/+/, '')) : ['*'];
  // No wildcard is appended; the caller is expected to include their own
  // (e.g. "logs/*"). A blank path list defaults to "*" so the statement covers
  // all objects in each bucket.
  const arns: string[] = [];
  for (const b of buckets) {
    for (const p of cleanedPaths) {
      arns.push(`arn:aws:s3:::${b}/${p || '*'}`);
    }
  }
  return arns;
}

const OBJECT_LEVEL = new Set([
  's3:GetObject*',
  's3:PutObject*',
  's3:DeleteObject*',
  's3:AbortMultipartUpload',
]);

export function generateS3Statements(
  permissions: S3Permission[],
  resource: S3Resource,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const buckets = bucketArns(resource.buckets);
  const objects = objectArns(resource.buckets, resource.paths);

  if (permissions.includes('manage')) {
    // Manage uses s3:* to keep the policy compact (policy-size limits matter
    // more than minimal privilege for this use case). Scoped to the bucket(s)
    // and their objects; the account-level ListAllMyBuckets statement is still
    // emitted separately because it requires Resource "*".
    statements.push({
      Sid: 'S3Manage',
      Effect: 'Allow',
      Action: ['s3:*'],
      Resource: [...buckets, ...objects],
    });
    statements.push({
      Sid: 'S3AccountLevel',
      Effect: 'Allow',
      Action: ['s3:ListAllMyBuckets'],
      Resource: '*',
    });
    // Manage is for control-plane only. Deny data-plane object actions unless
    // the caller also asked for the corresponding data permission.
    const dataDenies: string[] = [];
    if (!permissions.includes('read')) dataDenies.push('s3:GetObject*');
    if (!permissions.includes('write')) {
      dataDenies.push('s3:PutObject*', 's3:DeleteObject*');
    }
    if (dataDenies.length > 0) {
      statements.push({
        Sid: 'S3DenyObjectData',
        Effect: 'Deny',
        Action: dataDenies,
        Resource: objects,
      });
    }
    return statements;
  }

  const actions = new Set<string>();
  if (permissions.includes('read')) READ_ACTIONS.forEach((a) => actions.add(a));
  if (permissions.includes('write')) WRITE_ACTIONS.forEach((a) => actions.add(a));

  const objectActions: string[] = [];
  const bucketActions: string[] = [];
  for (const action of actions) {
    if (OBJECT_LEVEL.has(action)) {
      objectActions.push(action);
    } else {
      bucketActions.push(action);
    }
  }

  if (bucketActions.length > 0) {
    statements.push({
      Sid: 'S3BucketLevel',
      Effect: 'Allow',
      Action: bucketActions.sort(),
      Resource: buckets,
    });
  }
  if (objectActions.length > 0) {
    statements.push({
      Sid: 'S3ObjectLevel',
      Effect: 'Allow',
      Action: objectActions.sort(),
      Resource: objects,
    });
  }
  if (!permissions.includes('read')) {
    // Explicit deny on object reads when read access was not requested.
    statements.push({
      Sid: 'S3DenyObjectRead',
      Effect: 'Deny',
      Action: ['s3:GetObject*'],
      Resource: objects,
    });
  }
  return statements;
}
