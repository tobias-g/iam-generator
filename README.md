# IAM Generator

Interactive CLI utility that generates an AWS IAM policy document from a few high-level questions about the services, permissions, and resources you need access to.

Supported services: **S3**, **SNS**, **Lambda**, **ECS**, **ECR**, **EventBridge**, **ElastiCache**, **KMS**, **CloudWatch Logs**.

## Design philosophy

This generator deliberately trades a small amount of least-privilege precision for **compact, readable policies that stay well under AWS's [IAM length limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html#reference_iam-quotas-entity-length)** (6,144 chars for a managed policy, 2,048 for an inline user policy, etc.). It does that by:

- using action wildcards where the intent is unambiguous (e.g. `s3:GetObject*`, `s3:PutObject*`, `lambda:Invoke*`)
- collapsing `manage` permissions for SNS and Lambda to `sns:*` / `lambda:*` scoped to the specific topic / function ARN
- using `s3:*` (scoped to the bucket and its objects) for S3 `manage`, plus an account-level `s3:ListAllMyBuckets`

**Good fit if you want**:

- Deploy roles for IaC (Terraform, CloudFormation, CDK) that are tighter than `AdministratorAccess` but still fit inside IAM policy size limits.
- A quick way to scaffold a sensible per-resource policy.

**Not a good fit if you need**:

- Strict, audited, 100% least-privilege policies enumerating only the exact API calls your workload makes. For that, generate policies from CloudTrail (e.g. IAM Access Analyzer policy generation) or hand-author them.
- Policies that must avoid any service-level wildcards for compliance reasons.

## Requirements

- Node.js 18+
- npm

## Install

```bash
npm install
```

## Defaults via `.env`

The CLI will ask for the AWS **region** and **account ID** so it can build fully-qualified ARNs (used in the SNS and Lambda resource ARNs). To avoid typing these every time, copy the example file and fill in your defaults:

```bash
cp .env.example .env
```

```env
AWS_REGION=eu-west-1
AWS_ACCOUNT_ID=123456789012
```

If a value is set in `.env` (or the shell environment) the CLI skips the corresponding prompt. Any missing value falls back to an interactive question.

## Run

Run the interactive CLI directly from the source (via `ts-node`):

```bash
npm start
```

Or build to JavaScript and run the compiled binary:

```bash
npm run build
node dist/cli.js
```

You will be prompted for:

1. **AWS region** and **account ID** — skipped if `AWS_REGION` / `AWS_ACCOUNT_ID` are set in `.env` or the environment.
2. **Services** — pick any combination of S3, SNS, Lambda, ECS, ECR, EventBridge, ElastiCache, KMS, and CloudWatch Logs.
3. **Permissions** — for each chosen service:
   - S3: `read`, `write`, `manage`
   - SNS: `publish`, `subscribe`, `manage`
   - Lambda: `read`, `invoke`, `manage`
   - ECS: _none_ — ECS is **manage-only** (no permission prompt is shown)
   - ECR: _none_ — grants `ecr:*` on selected repositories (including image push/pull actions)
   - EventBridge: `read`, `trigger`, `manage`
   - CloudWatch Logs: `read` (query/read log events), `write` (create streams, put log events), `manage`
   - KMS: `read` (key metadata only, no decrypt), `decrypt`, `manage`
4. **Resources** — scope the policy to specific resources (leave blank for `*`). All resource inputs accept a **comma-separated list** so a single run can cover multiple buckets / topics / functions:
   - S3: bucket name(s) and object key(s)/prefix(es). Keys are used **as-is** — include your own wildcard, e.g. `logs/*`. When both lists are given the cross-product is used (every path is applied to every bucket).
   - SNS: topic name(s)
   - Lambda: function name(s)
   - ECS: cluster name(s), ECR registry/repository name(s), load balancer name(s), task (task-definition family) name(s), service name(s). Cluster × service uses the cross-product.
   - ECR: repository name(s)
   - EventBridge: event bus name(s), plus rule name(s) or bus-qualified rule path(s)
   - CloudWatch Logs: log group name(s) (or full ARNs); blank = all log groups
   - KMS: key ID(s) or full key ARN(s), plus alias name(s) (only used by `manage`)

The generated IAM policy JSON is printed to the terminal. The `manage` permission for S3, SNS, Lambda, EventBridge, ElastiCache, KMS, and CloudWatch Logs is intended for Terraform-style provisioning — **control-plane only**. To avoid accidentally granting data-plane access alongside provisioning rights, an explicit `Deny` is appended unless the matching data permission was also selected. ECS and ECR have no permission levels; ECR's `ecr:*` grants image data-plane actions as well as repository management:

| Service | Manage allows | Data-plane action denied unless... |
|---|---|---|
| S3 | `s3:*` on the bucket + its objects, plus `s3:ListAllMyBuckets` on `*` | `s3:GetObject*` denied unless `read` is also selected; `s3:PutObject*` and `s3:DeleteObject*` denied unless `write` is also selected |
| SNS | `sns:*` on the topic | `sns:Publish` denied unless `publish` is also selected |
| Lambda | `lambda:*` on the function | `lambda:Invoke*` denied unless `invoke` is also selected |
| KMS | `kms:*` on the key + alias ARNs, plus account-level `kms:CreateKey`, `kms:ListKeys` and `kms:ListAliases` on `*` | `kms:Decrypt` and `kms:ReEncrypt*` denied on the keys unless `decrypt` is also selected |
| CloudWatch Logs | `logs:*` on the log group(s) and their streams, plus account-level `logs:DescribeLogGroups` on `*` | Reading log data (`logs:GetLogEvents`, `FilterLogEvents`, `GetLogRecord`, `StartQuery`, `StartLiveTail`) denied unless `read` is also selected; `logs:PutLogEvents` denied unless `write` is also selected |
| ECS | `ecs:*` on cluster/service/task-definition, `ecr:*` on repository, `elasticloadbalancing:*` on load balancer, plus account-level `ecs:List*`/`ecs:Describe*` and `ecr:GetAuthorizationToken` on `*` | _n/a — ECS is manage-only, no data-plane denies_ |
| ECR | `ecr:*` on the repository (including image push/pull actions), plus account-level `ecr:GetAuthorizationToken` and `ecr:DescribeRegistry` on `*` | _n/a — ECR has no separate data permission levels_ |

Because IAM evaluates an explicit `Deny` ahead of any `Allow`, this guarantees a `manage`-only role can create, update, tag and delete resources but cannot read or write the data flowing through them. Combine `manage` with the relevant data permission(s) to lift the deny.

### Example

```text
$ npm start

? Which AWS services do you need permissions for? S3
? Select permissions for S3: read
? S3 bucket name(s), comma-separated (leave blank for all buckets): foo,bar
? S3 object key(s)/prefix(es), comma-separated, used as-is (include your own wildcard e.g. "logs/*"; blank = all objects): logs/*

Generated IAM policy:

{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3BucketLevel",
      "Effect": "Allow",
      "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketVersions"],
      "Resource": ["arn:aws:s3:::foo", "arn:aws:s3:::bar"]
    },
    {
      "Sid": "S3ObjectLevel",
      "Effect": "Allow",
      "Action": ["s3:GetObject*"],
      "Resource": ["arn:aws:s3:::foo/logs/*", "arn:aws:s3:::bar/logs/*"]
    }
  ]
}
```

## Tests

```bash
npm test
```

## Programmatic use

The prompt layer and policy-generation layer are separated so the generators can be reused (e.g. behind an API):

```ts
import { generatePolicy } from './src';

const policy = generatePolicy(
  [{ service: 's3', permissions: ['read'], resources: { buckets: ['my-bucket'], paths: ['logs/*'] } }],
  { region: 'eu-west-1', accountId: '123456789012' },
);
```
