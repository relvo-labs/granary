# Compatibility exceptions

Granary is an unofficial fork derived from MinIO. The following exceptions
apply to inherited S3 behavior.

## Proxy-injected SigV4 headers

Since issue #25, SigV4
requests carrying unsigned `x-amz-*` headers, such as CloudFront's injected
`X-Amz-Cf-Id`, are rejected with HTTP 400. Such deployments must strip the
header at the proxy or use a configuration that does not inject it. This
behavior is not relaxed by an allowlist.

## Unsigned MinIO extension headers

Since [issue #244](https://github.com/relvo-labs/granary/issues/244), SigV4
requests (Authorization header, presigned and streaming) are rejected with
HTTP 400 if they carry an `x-minio-*` header that changes a write, a delete or
an authorization decision and is not listed in `SignedHeaders`:
`x-minio-force-delete`, `x-minio-force-create`, `x-minio-source-*`,
`x-minio-replication-*` and `x-minio-meta-*`. The header's presence counts,
even with an empty value. Presigned V2 URLs can't cover these headers, so
requests using one together with any of them are always rejected.

`x-minio-extract` follows the same rules on uploads (PUT and POST), where it
also stores an index of the archive. Reads (GET, HEAD and listings) accept it
unsigned, for example next to a presigned URL.

minio-go, and therefore replication and the built-in options of `mc`, signs
these headers. Clients that build their own requests must sign them too. The
`mc --custom-header` option adds headers after signing, so it can't be used to
send them, including `x-minio-extract` on uploads. Requests with a V2
Authorization header and anonymous requests are unchanged.

## Presigned V2 query parameters

Since [issue #248](https://github.com/relvo-labs/granary/issues/248),
presigned V2 URLs are rejected with HTTP 403 (`SignatureDoesNotMatch`) if their
query contains something the signature doesn't cover:

- On requests other than GET and HEAD, parameters stored as object metadata:
  `x-amz-meta-*`, `x-minio-meta-*`, `x-amz-storage-class`, `x-amz-tagging`,
  `x-amz-replication-status`, `content-type`, `cache-control`,
  `content-language`, `content-encoding` and `content-disposition`, in any
  letter case. Also the `object-lock`, `replication`, `replication-reset` and
  `restore` subresources, which V2 doesn't sign.

  `content-type` and `x-amz-*` parameters are accepted if they repeat a signed
  header, as in URLs created by AWS SDKs: once, and with exactly the value of
  the header, which must be sent once too.
- On all requests, a parameter V2 does sign, such as `versionId`, that is
  repeated or encoded so that the signed value isn't the one used. The same
  applies to the authentication parameters `AWSAccessKeyId`, `Signature` and
  `Expires`; see the next section.

Send metadata as `x-amz-*` headers when signing, or use SigV4, which signs the
whole query. The metadata of a presigned V2 upload now comes only from its
headers; the expiry of the URL is no longer stored as the object's `Expires`
metadata. Other parameters, SigV4, V2 Authorization headers and anonymous
requests are unchanged.

## One verified identity per request

The account whose signature was verified is the one used for authorization,
audit records, bucket notifications and requests to other servers of a
federation. Ambiguous authentication parameters are rejected. **Upgrade as soon
as possible.**

- Presigned V2 URLs must contain `AWSAccessKeyId`, `Signature` and `Expires`
  exactly once each, spelled like this. A repeated parameter, also in another
  letter case, fails with HTTP 403 (`SignatureDoesNotMatch`). A missing or empty
  `Signature` or `Expires`, or an empty `AWSAccessKeyId`, fails with HTTP 400
  (`AuthorizationQueryParametersError`). Without `AWSAccessKeyId` the request is
  anonymous, as before. A name only present in another letter case counts as
  missing.
- Credentials in the query never replace those of an Authorization header.
  Requests with both were already rejected with HTTP 400.
- A session token sent with a service account that has an expiry must be its
  own, as for temporary credentials. Service accounts don't need a token; remove
  a leftover `x-amz-security-token` or `AWS_SESSION_TOKEN`.
- Bucket notifications of anonymous requests have an empty `principalId`. For
  POST policy uploads, audit records and bucket notifications now name the
  signing account, which was empty before.
- Audit records contain the claims of a session token only if the token belongs
  to the account signing the request.

Presigned V2 URLs created by minio-go and by botocore, the core of the AWS SDK
for Python, aren't affected.

## Proxied DeleteObjectTagging

Since [PR #51](https://github.com/relvo-labs/granary/pull/51), a
`DeleteObjectTagging` request proxied to replication targets first reads the
remote tags for authorization. The replication target credentials must also
have `s3:GetObjectTagging` permission, in addition to the permission needed
to delete tags.

With multiple targets, any target's tag-read error other than a missing
object/version (`NoSuchKey` or `NoSuchVersion`), including HTTP 403 or 5xx,
fails the whole delete before tags are removed. This is intentional
fail-closed behavior; previously, one successful proxied delete sufficed.
Review target credential policies and target availability when upgrading.
See [issue #54](https://github.com/relvo-labs/granary/issues/54) for the
compatibility follow-up.

## Forwarding headers require trusted proxies

Since [issue #108](https://github.com/relvo-labs/granary/issues/108)
(CVE-2026-55820, MinIO advisory MSA-2026-011), the client IP address is the
TCP peer unless that peer is listed in the `api` setting
`trusted_upstream_proxies` (`MINIO_API_TRUSTED_UPSTREAM_PROXIES`). Earlier
releases always trusted `X-Forwarded-For`, `X-Real-IP` and `Forwarded`, so any
client could choose the address used for `aws:SourceIp` policy conditions,
audit and trace records, bucket notifications and the per-IP LDAP
failed-login limit. The default now trusts no proxy.

When upgrading a deployment behind a reverse proxy or load balancer without
setting this value, all of these see the proxy's address instead of the
client's: `aws:SourceIp` allow conditions for client ranges stop matching
(requests are denied), deny conditions for client ranges stop matching,
audit records show the proxy, and all clients share the proxy's per-IP LDAP
counter (default 50 failures per window). Set the proxies' addresses before
or during the upgrade; see
[trusted upstream proxies](../config/README.md#trusted-upstream-proxies).
Also:

- With the SFTP or FTP server enabled, add `127.0.0.1` if `aws:SourceIp`
  conditions must apply to those clients' addresses.
- For requests proxied between Granary servers, add the servers' addresses
  if `aws:SourceIp` must see the original client there. Such requests now
  carry only the sending server's view of the client in `X-Forwarded-For`
  and `X-Real-IP`, not the client's forwarding chain, and no `Forwarded`.
- Proxies must append to or overwrite `X-Forwarded-For`, and overwrite or
  remove `X-Real-IP` and `Forwarded` unless they set them.
- Requests from a listed proxy whose deciding forwarding header cannot be
  parsed strictly (for example host names in `X-Forwarded-For` or
  `Forwarded`, unterminated quotes, several `X-Real-IP` headers) are
  rejected with HTTP 400. Obfuscated identifiers and `unknown` are accepted
  but are not reported as the client address.
- Listing the console's own address (`127.0.0.1` or the server address)
  also trusts the client address the embedded console forwards, which it
  takes unvalidated from the browser request's `X-Forwarded-For`.
- Requests proxied between Granary servers that include `Forwarded`,
  `X-Real-IP` or `X-Forwarded-For` in their SigV4 `SignedHeaders` fail
  signature verification on the receiving server, because the sending
  server removes or overwrites those headers. Common S3 clients do not sign
  them.
- Unlike MinIO AIStor's `trusted_upstream_proxies`, an empty value does not
  keep the old behavior; `-` is accepted and also trusts no proxy.

## Root access off requires strong root credentials

Since [issue #161](https://github.com/relvo-labs/granary/issues/161), the
server refuses to start when `MINIO_API_ROOT_ACCESS` turns root access off
and the root access and secret key are the public defaults
(`minioadmin`/`minioadmin`). Any value other than `on`, including one made of
whitespace only, turns root access off, as at runtime. Earlier
releases started with the default credentials, and because the root secret
also signs internode (storage, peer, lock and grid) and STS tokens, anyone
reaching the API port could mint tokens the cluster accepts. The check runs
before the server listens.

Before upgrading such a deployment, set strong `MINIO_ROOT_USER` and
`MINIO_ROOT_PASSWORD` (or `MINIO_ROOT_USER_FILE` and
`MINIO_ROOT_PASSWORD_FILE`) to the same values on every server. These
deployments keep starting:

- root access on, including with the default credentials (warning only);
- configured root credentials, including the legacy `MINIO_ACCESS_KEY` and
  `MINIO_SECRET_KEY` and the `--config` file;
- credentials from a legacy (version 33 or earlier) `config.json` in the
  config directory. They are now also used for internode tokens from the
  start, instead of only after the configuration is loaded;
- `MINIO_API_ROOT_ACCESS=off` exactly with a KMS that allows MAC operations,
  which keeps deriving the root credentials.

Legacy credentials stored only in the backend configuration
(`.minio.sys/config/config.json` in the version 33 format) can't be read
before the server listens, so such a deployment with root access turned off
through `MINIO_API_ROOT_ACCESS` must set the root credentials explicitly.
Without a KMS it is refused at startup. With a KMS deriving the root
credentials, it is refused once the configuration is loaded, because the
legacy credentials would replace the ones internode tokens are already
signed with.

Turning root access off only through the stored `api` setting `root_access`
(`mc admin config set ALIAS api root_access=off`) is not covered by this
check; see [issue #185](https://github.com/relvo-labs/granary/issues/185).
Set strong root credentials before doing so.

## Batch expiration keeps versions protected by Object Lock

Since [issue #206](https://github.com/relvo-labs/granary/issues/206), batch
expiration skips object versions under `COMPLIANCE` or `GOVERNANCE` retention
or legal hold, and continues with the others. Earlier releases permanently
deleted them. The state at the time of deletion counts, including protection
set after the job listed the version. Existing jobs need no changes, but in
buckets with Object Lock enabled:

- Scheduled jobs can leave protected versions behind, also more than
  `retainVersions`. They are not retried once the job has ended; a job started
  after the protection has ended expires them if the object still matches its
  rules. Rules look at the latest version, so a job that only has rules of
  `type: deleted` does not select them again once the delete marker is gone.
  Use a rule of `type: object` for them.
- A version with incomplete or invalid lock metadata on any drive is kept and
  reported as failed. Setting a valid value while all drives are online
  replaces it.
- With `MINIO_NTP_SERVER` set, versions with a retention are kept and reported
  as failed while the server does not answer.
- An object version waiting for its deletion to be replicated is kept while it
  is protected. Delete markers in that state are expired as before.
- A version is kept as long as the copy on any drive that can be read shows
  protection. After a legal hold or governance retention has been removed, the
  version can therefore be kept longer if a drive missed that change, until its
  copy is repaired. Healing does not yet replace a copy that differs only in its
  lock settings ([issue #246](https://github.com/relvo-labs/granary/issues/246));
  remove the protection again while all drives are online to update it.
- When a delete marker or a newer unprotected version is expired, a remaining
  protected version becomes the current version and is visible to `GET` and
  listings again.
- `retainVersions: 0` deletes the listed versions one by one instead of the
  whole object at once. This is slower, and versions written after the listing
  are kept. The latest version is deleted last, and kept if another version of
  the object could not be deleted. It has its own `retry` attempts, which start
  after the other versions are done.
- Several prefixes of a job are processed in sorted order, and prefixes
  covered by another one are ignored.

Skipped versions count neither as deleted nor as failed, and a job that only
skipped versions completes. Their number is `objectsProtected` in the JSON
result sent to the job's `notify` endpoint (`0` for other job types), and in the
server log when a job ends. The admin API type used by `mc batch status` has no
field for it. See [batch jobs](../batch-jobs/README.md#buckets-with-object-lock).

For any bucket, a job no longer deletes anything while it cannot read the
bucket's Object Lock configuration; the affected versions are reported as
failed. A job that could not delete a delete marker is now reported as failed
instead of complete, even if everything else was deleted.

Servers can read the progress of jobs saved by earlier releases and the other
way around. An earlier release that resumes a job still deletes protected
versions, so upgrade all servers before running expiration jobs on buckets with
Object Lock, and cancel such jobs before a downgrade.
