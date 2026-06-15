# Requiorements

## technical

- this is a nodejs project
- lets use typescript so our functions params can have types
- we should be able to run the utility script from the terminal
- a unit testing framework should be used you can choose what is the most suitable
- the user terminal input and functions to generate policies should be seperate as to the generation functions can later be re-used say for an API interface
- for now only add a single unit test as a sanity check. we'll fill out the tests later.


## functional

- the iam generator command/script should interactivly ask:
    1. What AWS services (for now only have S3, SNS and Lambda as options)
    2. Then for each service chosen what permissions (these are high level permissions). For S3 these should be "read", "write" and "manage". For SNS these should be "publish", "subscribe" and "manage". For Lambda these should be "read", "invoke" and "manage".
    3. For each service we then ask what resources. For S3 this should be "bucket name" and "path". For SNS it should be "topic name" for Lambda it should be "function name". When these are left blank we assume all resources "*" to be used.
- once the information is gathered each service has functions that take the permissions and resource information provided to generate the IAM policies.
- the policies are then combined into one json document and printed to the terminal
- the manage permissions refer to the permissions needed to provision the resource which includes create, update and delete the resource. It also includes setting the tags. It also includes where applicable setting policies e.g. bucket polciies also once again add, update and remove.