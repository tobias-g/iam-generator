import { AwsContext, KmsPermission, KmsResource, PolicyStatement } from '../types';

// Read-only metadata actions; none of these can decrypt or expose key material.
const READ_ACTIONS = [
  'kms:DescribeKey',
  'kms:GetKeyPolicy',
  'kms:GetKeyRotationStatus',
  'kms:ListGrants',
  'kms:ListKeyPolicies',
  'kms:ListResourceTags',
];

// DescribeKey is included because most SDK / service integrations call it before decrypting.
const DECRYPT_ACTIONS = ['kms:Decrypt', 'kms:DescribeKey'];

// Actions that reveal plaintext of existing ciphertext; ReEncrypt* decrypts the source ciphertext.
const DENIED_DECRYPT_ACTIONS = ['kms:Decrypt', 'kms:ReEncrypt*'];

function keyArns(context: AwsContext, keys?: string[]): string[] {
  const base = `arn:aws:kms:${context.region}:${context.accountId}:key`;
  if (!keys || keys.length === 0) return [`${base}/*`];
  return keys.map((k) => (k.startsWith('arn:') ? k : `${base}/${k}`));
}

function aliasArns(context: AwsContext, aliases?: string[]): string[] {
  const base = `arn:aws:kms:${context.region}:${context.accountId}:alias`;
  if (!aliases || aliases.length === 0) return [`${base}/*`];
  return aliases.map((a) => {
    if (a.startsWith('arn:')) return a;
    return `${base}/${a.replace(/^alias\//, '')}`;
  });
}

export function generateKmsStatements(
  permissions: KmsPermission[],
  resource: KmsResource,
  context: AwsContext,
): PolicyStatement[] {
  const statements: PolicyStatement[] = [];
  const keys = keyArns(context, resource.keys);

  if (permissions.includes('manage')) {
    statements.push({
      Sid: 'KmsManage',
      Effect: 'Allow',
      Action: ['kms:*'],
      // Alias create/update/delete requires permission on the alias as well as the key.
      Resource: [...keys, ...aliasArns(context, resource.aliases)],
    });
    // CreateKey, ListKeys and ListAliases do not support resource-level permissions.
    statements.push({
      Sid: 'KmsAccountLevel',
      Effect: 'Allow',
      Action: ['kms:CreateKey', 'kms:ListKeys', 'kms:ListAliases'],
      Resource: '*',
    });
    // Manage is control-plane only: deny decryption unless explicitly requested.
    if (!permissions.includes('decrypt')) {
      statements.push({
        Sid: 'KmsDenyDecrypt',
        Effect: 'Deny',
        Action: DENIED_DECRYPT_ACTIONS,
        Resource: keys,
      });
    }
    return statements;
  }

  const actions = new Set<string>();
  if (permissions.includes('read')) READ_ACTIONS.forEach((a) => actions.add(a));
  if (permissions.includes('decrypt')) DECRYPT_ACTIONS.forEach((a) => actions.add(a));

  if (actions.size === 0) return statements;

  statements.push({
    Sid: 'KmsAccess',
    Effect: 'Allow',
    Action: [...actions].sort(),
    Resource: keys,
  });

  if (permissions.includes('read')) {
    statements.push({
      Sid: 'KmsAccountLevel',
      Effect: 'Allow',
      Action: ['kms:ListKeys', 'kms:ListAliases'],
      Resource: '*',
    });
  }
  return statements;
}
