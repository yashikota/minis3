# Minis3 🪣

[![codecov](https://codecov.io/gh/yashikota/minis3/graph/badge.svg?token=16VPV4FWZE)](https://codecov.io/gh/yashikota/minis3)
[![s3-tests](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/yashikota/minis3/main/.github/badges/s3-tests.json&cacheSeconds=300)](https://github.com/yashikota/minis3/actions/workflows/s3tests.yaml)
[![AWS Behavioral](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/yashikota/minis3/main/.github/badges/aws-behavioral.json&cacheSeconds=300)](https://github.com/yashikota/minis3/actions/workflows/aws-eval.yaml)
[![AWS Wire](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/yashikota/minis3/main/.github/badges/aws-wire.json&cacheSeconds=300)](https://github.com/yashikota/minis3/actions/workflows/aws-eval.yaml)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/yashikota/minis3)

Sometimes you want to test code which uses S3, without making it a full-blown integration test. Minis3 implements (parts of) the S3 server, to be used in unittests. It enables a simple, cheap, in-memory, S3 replacement, with a real TCP interface. Think of it as the S3 version of `net/http/httptest`

<img width="962" height="873" alt="minis3" src="https://github.com/user-attachments/assets/cc204216-f665-4f08-b6e4-bc56cfb0bd3b" />

## Usage

### Use as a Go package

```bash
go get github.com/yashikota/minis3
```

```go
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/yashikota/minis3"
)

func main() {
	// 1. Start minis3
	server := minis3.New()
	server.Start()
	defer server.Close()
	fmt.Printf("minis3 started at %s\n", server.Addr())

	// 2. Configure AWS SDK to use minis3
	cfg, err := config.LoadDefaultConfig(
		context.TODO(),
		config.WithRegion("us-east-1"),
		config.WithCredentialsProvider(
			aws.CredentialsProviderFunc(func(ctx context.Context) (aws.Credentials, error) {
				return aws.Credentials{
					AccessKeyID:     "test",
					SecretAccessKey: "test",
					SessionToken:    "",
				}, nil
			}),
		),
	)
	if err != nil {
		log.Fatalf("unable to load SDK config, %v", err)
	}

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String("http://" + server.Addr())
		o.UsePathStyle = true // Important: minis3 currently supports path style
	})

	// 3. Create Bucket
	bucketName := "example-bucket"
	_, err = client.CreateBucket(context.TODO(), &s3.CreateBucketInput{
		Bucket: aws.String(bucketName),
	})
	if err != nil {
		log.Fatalf("failed to create bucket: %v", err)
	}
	fmt.Printf("Created bucket: %s\n", bucketName)

	// 4. Put Object
	key := "example-key"
	_, err = client.PutObject(context.TODO(), &s3.PutObjectInput{
		Bucket: aws.String(bucketName),
		Key:    aws.String(key),
		Body:   strings.NewReader("Hello from minis3 example!"),
	})
	if err != nil {
		log.Fatalf("failed to put object: %v", err)
	}
	fmt.Printf("Put object: %s\n", key)

	// 5. Get Object
	resp, err := client.GetObject(context.TODO(), &s3.GetObjectInput{
		Bucket: aws.String(bucketName),
		Key:    aws.String(key),
	})
	if err != nil {
		log.Fatalf("failed to get object: %v", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatalf("failed to read object body: %v", err)
	}
	fmt.Printf("Got object content body: %s\n", string(bodyBytes))
	fmt.Printf("Got object content type: %s\n", *resp.ContentType)
}
```

### Run as a standalone S3-compatible server

Install the binary:  

```bash
go install github.com/yashikota/minis3/cmd/minis3@latest
```

Or download from [Releases](https://github.com/yashikota/minis3/releases/latest).  

Start the server (default port is `9191`):  

```bash
minis3
```

Use a custom port:  

```bash
minis3 --port 9000
```

Health check:  

```bash
curl -i http://127.0.0.1:9191/health
```

To serve HTTPS, supply both the PEM certificate chain and the matching private key.
Use a certificate whose subject alternative names include the endpoint hostname or IP.

```bash
minis3 --port 9443 --tls-cert cert.pem --tls-key key.pem
curl --cacert ca.pem https://127.0.0.1:9443/health
```

For the Go API, use `minis3.RunAddrTLS(addr, certFile, keyFile)` or
`server.StartAddrTLS(addr, certFile, keyFile)`. The HTTP entry points still
use plain HTTP.

For local tests that compare HTTP and HTTPS requests against the same bucket,
add `--tls-allow-http` to the HTTPS command. This option binds only to
`127.0.0.1` and permits plaintext traffic on the same port. The Go equivalent
is `minis3.RunLocalDualProtocol(port, certFile, keyFile)`.

## 📋 Supported Operations

> [!Note]
> Minis3 runs in memory. One endpoint serves buckets in multiple logical regions. Regional listing filters and expected-owner checks use the stored bucket identity. Region names do not provide physical isolation.
> MFA Delete checks the header format only. Encryption settings and KMS key references are metadata. Object bytes remain in memory in plaintext.

### Defaults for new buckets

General purpose buckets created over HTTP start with `BucketOwnerEnforced` and all four S3 Block Public Access settings enabled. For tests that need ACLs, set `ObjectOwnership` to `ObjectWriter` or `BucketOwnerPreferred`. To test a public grant, also configure the bucket's public access block explicitly.

New uploads default to SSE-S3 (`AES256`). Use the continuation token returned by the matching list operation when fetching the next page.

### Scope of emulation

Use `http://localhost:9191/.website/<bucket>/` on the server port for anonymous S3 website reads. Only GET and HEAD are supported. The normal REST endpoint continues to serve stored objects without applying website routing rules.

Directory buckets support zonal names, sessions, listings and atomic `RenameObject` requests. S3 Control supports local access points and bucket resource tags. For SDKs that prefix the endpoint host with an account ID or access point name, use a resolvable loopback domain such as `localhost` and include `*.localhost` in the TLS certificate.

The following integrations run in memory and never provision AWS resources.

- IAM and STS model a subset of users, roles, permissions and sessions. Replication runs synchronously between local versioned buckets, using rule filters, priority and local IAM permissions.
- Event notifications can reach local SQS queues. Lambda destinations store records locally without executing function code. No external messages are sent.
- CloudFormation supports a subset of templates for S3 buckets, bucket policies and IAM roles. Updates can change supported properties in place. Bucket renames require retaining the old bucket.
- S3 Metadata models table configuration and table identity. It does not populate queryable tables with object data.

### Selected operations by category

<details>
<summary>🪣 Bucket operations</summary>

`ListBuckets`, `CreateBucket`, `DeleteBucket`, `HeadBucket`, `GetBucketLocation`, `GetBucketVersioning`, `PutBucketVersioning`, `GetBucketTagging`, `PutBucketTagging`, `DeleteBucketTagging`, `GetBucketPolicy`, `PutBucketPolicy`, `DeleteBucketPolicy`, `GetBucketPolicyStatus`, `GetBucketAcl`, `PutBucketAcl`, `GetBucketOwnershipControls`, `PutBucketOwnershipControls`, `DeleteBucketOwnershipControls`, `GetBucketRequestPayment`, `PutBucketRequestPayment`, `GetBucketLogging`, `PutBucketLogging`, `DeleteBucketLogging`, `GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetBucketLifecycleConfiguration`, `PutBucketLifecycleConfiguration`, `DeleteBucketLifecycle`, `GetBucketEncryption`, `PutBucketEncryption`, `DeleteBucketEncryption`, `GetBucketCors`, `PutBucketCors`, `DeleteBucketCors`, `GetBucketWebsite`, `PutBucketWebsite`, `DeleteBucketWebsite`, `GetPublicAccessBlock`, `PutPublicAccessBlock`, `DeletePublicAccessBlock`, `ListDirectoryBuckets`, `CreateSession`, `GetBucketReplication`, `PutBucketReplication`, `DeleteBucketReplication`

</details>

<details>
<summary>📦 Object operations</summary>

`PutObject`, `GetObject`, `DeleteObject`, `DeleteObjects`, `CopyObject`, `HeadObject`, `ListObjects`, `ListObjectsV2`, `ListObjectVersions`, `GetObjectAcl`, `PutObjectAcl`, `GetObjectAttributes`, `GetObjectTagging`, `PutObjectTagging`, `DeleteObjectTagging`, `RestoreObject`, `RenameObject`, `PostObject` (browser-based multipart form upload)

</details>

<details>
<summary>🔒 Object Lock operations (6)</summary>

`GetObjectLockConfiguration`, `PutObjectLockConfiguration`, `GetObjectRetention`, `PutObjectRetention`, `GetObjectLegalHold`, `PutObjectLegalHold`

</details>

<details>
<summary>📤 Multipart upload operations (8)</summary>

`CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`, `ListMultipartUploads`, `ListParts`, `GetPart`, `UploadPartCopy`

</details>

### API-Specific Limitations

| Operation | Unsupported optional fields / simplified behavior |
| --------- | ------------------------------------------------- |
| `UploadPartCopy` | `CopySourceSSECustomerAlgorithm`, `CopySourceSSECustomerKey`, `CopySourceSSECustomerKeyMD5`, `SSECustomerAlgorithm`, `SSECustomerKey`, `SSECustomerKeyMD5` |
| `RestoreObject` | Restores complete instantly; `x-amz-restore` always reports `ongoing-request="false"` once restored |
| `PutObject` / `CopyObject` with `aws:kms` | `x-amz-server-side-encryption-aws-kms-key-id` is optional (omitted → default key is assumed, per AWS); headers are stored, no actual encryption |
| `PutBucketPolicy` | Policies are validated strictly (unknown elements, actions, condition operators or malformed values are rejected with `MalformedPolicy`); `Principal`/`NotPrincipal` (`AWS` account IDs, account-root and user ARNs, `CanonicalUser`, `Service`), `Action`/`NotAction`, `Resource`/`NotResource` and every IAM condition operator family (String, Numeric, Date, Bool, Binary, IpAddress, Arn, Null, with `IfExists` and `ForAllValues`/`ForAnyValue`) are evaluated. `NotPrincipal` with `Allow` is rejected; `Resource` may be omitted and duplicate `Sid`s are accepted (as RGW does) |
| `GetObject` `Range` | One range per request, as in AWS. A multi-range, reversed or malformed header is ignored and the whole object is returned with 200; a range that starts past the end, or `bytes=-0`, returns 416 `InvalidRange` |
| MFA Delete | `x-amz-mfa` must be present and well formed (`<serial> <code>`); the code itself is not checked |

### Additional Features

- **Conditional Headers:** If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since (for GetObject/HeadObject)
- **Presigned URLs:** SigV4 and SigV2 presigned URLs are verified (signature, access key and expiry)
- **SigV2 `Authorization` header:** the access key, the HMAC-SHA1 signature and the `Date`/`x-amz-date` skew are verified
- **AWS Chunked Encoding:** Transparent decoding of `aws-chunked` transfer encoding
- **Response Header Overrides:** GetObject query parameters (`response-content-type`, `response-content-disposition`, etc.)
- **Copy Source Conditionals:** `x-amz-copy-source-if-match`, `x-amz-copy-source-if-none-match`, `x-amz-copy-source-if-modified-since`, `x-amz-copy-source-if-unmodified-since`
- **Authorization:** Every operation is authorized with the IAM action from the S3 API Reference (for example `DeleteBucketTagging` → `s3:PutBucketTagging`, `GetObject?versionId` → `s3:GetObjectVersion`), against the bucket policy, ownership, ACLs (READ/WRITE/READ_ACP/WRITE_ACP only grant the actions AWS maps them to), Object Ownership and the public access block. `DeleteObjects` authorizes each key and reports denied keys as `AccessDenied`; POST Object authorizes the form's signer. As in RGW, only the bucket owner may change bucket logging
- **Object Lock Enforcement:** Delete-time retention/legal hold checks with `x-amz-bypass-governance-retention` support (honoured only when the caller holds `s3:BypassGovernanceRetention`)
- **StorageClass:** Supported on PutObject, CopyObject, and multipart uploads
- **SSE Headers:** Server-side encryption headers are stored and returned (mock only, no actual encryption)
- **Request IDs:** `x-amz-request-id` and `x-amz-id-2` headers on every response
- **Metadata/Tagging Directives:** `x-amz-metadata-directive` and `x-amz-tagging-directive` for CopyObject
- **Content-Type Default:** Defaults to `binary/octet-stream` for PUT requests without a content type
- **POST Object (browser upload):** `POST /{bucket}` with `multipart/form-data` (`key`, `file` fields, optional POST policy/signature validation, tagging, checksum, and metadata fields)
- **Bucket logging flush (test extension):** `POST /{bucket}?logging` force-flushes pending server-access-log batches for the bucket
- **CreateBucket idempotency:** A repeated create by the owner can succeed in `us-east-1`. Other regions return `BucketAlreadyOwnedByYou`
- **Admin ForceDeleteBucket (test extension):** `DELETE /_minis3/buckets/{bucket}` removes a bucket and all its objects unconditionally

## 🧪 Development & Testing

- `task lint`: Run lint and formatting checks.
- `task unit-test`: Run unit tests with race detection and shuffled order.
- `task sdk-test`: Run integration tests in `integration/sdk`.
- `task s3-test`: Run Ceph `s3-tests` in Docker.
- `task aws-eval-wire`: Replay recorded S3 requests and compare responses with AWS.
- `task aws-eval-behavioral`: Run S3 workflows through the AWS SDK.
- `task aws-eval`: Run Wire and Behavioral sequentially.
- `task test`: Run `unit-test`, `sdk-test`, `s3-test`, and `aws-eval`, in that order.
- `task formal`: Model-check the TLA+ specifications in `formal/tla` with the static TLC binary from [tlc-static](https://github.com/yashikota/tlc-static) (installed through aqua; no Java needed) and run the Go model-based tests.
- `task tobari`: Measure scoped coverage with tobari (outputs `./tobari/tobari.json`).
- `task tobari-html`: Generate an HTML coverage report from `tobari/tobari.json`.

### AWS S3 evaluation

The AWS tasks use the same pinned [AWS Emulator Evaluation Suite](https://github.com/aws/aws-emulator-evaluation-suite) as CI. Run them on Linux with Git, Go, Python 3, OpenSSL and uv installed. Behavioral checks also require [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) on your PATH. The first run downloads the suite and its locked dependencies into `.aws-eval/`. Tests run against fresh local minis3 servers and require no AWS credentials. Allow extra time for large copies and session expiration checks.

Open `.aws-eval/results/{wire,behavioral}/summary.json` for counts or see the adjacent `verdicts.json` and `reports/` for individual results. The badges show passing cases divided by all cases on main. Each Wire fixture counts once, regardless of its number of steps. As in CI, individual AWS mismatches are reported without failing the task. Setup failures and runs with no passing cases fail the task.

### Formal verification

`formal/tla` holds TLA+ specifications that the TLC model checker explores exhaustively within small bounds:

- `S3Versioning.tla`: versioning states (Unset → Enabled ⇄ Suspended), null-version replacement, delete markers, permanent deletes, Object Lock and legal holds. Invariants include a unique null version, unique version IDs, newest-first ordering, and "Object Lock implies versioning enabled"; temporal properties include "a bucket never returns to unversioned" and "a version under legal hold is never removed".
- `S3BucketPolicy.tla`: bucket policy evaluation over every statement shape (Principal/NotPrincipal, Action/NotAction, Resource/NotResource, conditions). TLC checks that the implementation-shaped single-pass fold equals the declarative "explicit Deny wins, else any Allow" semantics, that statement order is irrelevant, that Deny is sticky and Allow is monotone, that anonymous callers are matched only through `*`, and that the Not* elements are exact complements. `S3BucketPolicyPairs.cfg` explores all two-statement policies.
- `S3Authorization.tla`: the access decision for one request, over every combination of caller (owner, other user, anonymous), action kind, policy verdict, public policy, ACL grant, Object Ownership and public access block settings (4,800 requests). TLC checks that the implementation's sequence of checks equals a declarative rule, that an explicit Deny wins except for the owner managing the policy, that BucketOwnerEnforced ignores ACLs, that IgnorePublicAcls and RestrictPublicBuckets behave as documented, that a failed conditional Allow does not fall back to ACLs, that configuration actions need ownership or a policy, and that grants and Allows are monotone. Enforcing ownership lets the bucket owner read object ACLs even when an earlier ACL omitted that grant.
- `S3PolicyCondition.tla`: the IAM condition operator algebra over every match relation: negation is the complement for plain operators, `IfExists` only changes the missing-key case, `ForAllValues`/`ForAnyValue` on empty sets, De Morgan duality between the set qualifiers and negation, value lists are disjunctions, and `Null` is a presence test.
- `S3ListPaging.tla`: the continuation-marker rules shared by ListObjects V1/V2, ListObjectVersions and ListMultipartUploads (common prefixes count toward max-keys; resuming after `(key, version)`). TLC checks that paging returns every entry exactly once, in order, sets IsTruncated exactly when entries remain, and terminates.

The implementation is tied to the models by Go tests that run the same rules against the real backend:

- `internal/backend/model_versioning_test.go`: a reference model of the versioning spec stepped in lockstep with the backend over random operation sequences (`TestVersioningModelRandomSequences`, `FuzzVersioningModel`).
- `internal/backend/paging_property_test.go`: page-by-page listings compared against an independent oracle (`TestListPagingProperties`, `FuzzListPagingProperties`).
- `internal/handler/authorization_model_test.go`: builds every request of the authorization model against a real bucket and compares the router's decision with the model (`TestAuthorizationModel`); `internal/handler/operations_test.go` checks the operation → IAM action table for every route and that exactly those actions decide each operation (`TestOperationTable`, `TestOperationAuthorizationMatrix`).
- `internal/backend/policy_model_test.go`: the policy and condition models transcribed in Go and compared against the real policy validator and evaluator for every single statement, every statement pair, and random long policies (`TestBucketPolicyModel*`, `TestPolicyConditionModel`).

Run everything with `task formal`, or only TLC with `formal/tla/check.sh`.

### `task s3-test` marker policy

By default, `task s3-test` excludes tests marked with `fails_on_aws` and `fails_on_rgw` via `PYTEST_ADDOPTS` in `integration/s3-test/compose.yaml`.

This keeps the default suite focused on AWS-compatible behavior and avoids known non-AWS/non-RGW expectation tests in daily runs.

To run the full suite (including those markers), run from `integration/s3-test`:

```bash
docker compose run --rm -e PYTEST_ADDOPTS="" s3tests
```

## Credits

[Miniredis](https://github.com/alicebob/miniredis) is a Redis test server, used in Go unittests. Minis3 is inspired by Miniredis.  
