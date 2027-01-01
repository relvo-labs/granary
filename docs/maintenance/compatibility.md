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

## Replication into Object Lock protected versions

Since issue #178, `s3:ReplicateObject` and `X-Amz-Replication-Status: REPLICA`
do not permit replacing the content of an existing version protected by active
COMPLIANCE retention or legal hold. Active GOVERNANCE retention requires both
`X-Amz-Bypass-Governance-Retention: true` and
`s3:BypassGovernanceRetention`; replication sends no bypass. The GOVERNANCE
check covers every request that writes to an existing version, not only those
marked `REPLICA`: replication requests without that status, such as batch
replication, and multipart completion are checked too. The check uses the
version actually written, including the null version of a directory object
(`prefix/`). Ordinary writes of directory objects have their own rules, see
[below](#protected-folder-markers-are-kept).

Only metadata-only CopyObject replication within the same bucket, object and
version may synchronize tags, retention, legal hold and other metadata.
Copies that rewrite data (including storage class or checksum changes) are
content writes and are subject to the lock. Missing destination versions and
unprotected versions continue to accept replica content.

Synchronizing the metadata of a destination version that a lifecycle rule has
moved to a remote tier leaves its content in that tier. If the version was
restored, the temporary copy and its expiry date are kept as well. The requested
storage class, from the header or the query, is compared with the class stored
for the version. A tier name, which a restore stores in its place, counts as the
default class. Asking for another class is a content write.

Restoring a version from a remote tier no longer changes what identifies it: the
ETag, size, parts, `Expires` and modification time stay the same, also after the
restored copy expired. Earlier releases changed the ETag of encrypted and
compressed versions, and the reported size of some multipart ones, so that
replication sent their content again. They also lost `Expires`, could fail to
restore compressed multipart versions, and restored a null version as a new
version if the bucket was versioned. A restore still removes the tags of the
version.

Metadata replication treats the lock of the destination version as follows
(issues #178 and #194):

- A lock that the request does not mention, or that has no newer source
  timestamp, is kept. Earlier releases dropped the retention when the same
  version was synchronized again.
- A retention with a newer source timestamp follows the rules of
  PutObjectRetention. Extending it is replicated. Shortening or removing
  COMPLIANCE, or changing its mode, is rejected. Shortening, removing or
  changing the mode of GOVERNANCE (including to COMPLIANCE) needs a bypass,
  which replication does not send. After such a change on the source, the
  replication of that version fails until the destination is changed by hand.
- A legal hold follows the newer explicit `ON` or `OFF`, and still requires
  `s3:PutObjectLegalHold`.

When upgrading:

- **Compare the retention of replicated versions on both sides.** A replica
  that already lost its retention does not get it back by itself; set the
  retention again, on the source with a new timestamp or on the destination.
- **Check encrypted and compressed versions that an earlier release restored from
  a tier, on either side.** They keep the changed ETag, also after the restored
  copy expired, and cannot be repaired automatically. Replication still takes
  them for new content, which a protected destination version rejects: tag
  changes, retention extensions and legal holds do not reach it, and the
  replication status is `FAILED`. Such versions have a different ETag or size on
  each side. Set the retention and the legal hold on the destination by hand,
  and repeat that for every later change. Unprotected destination versions are
  replaced by the next synchronization, which moves their content out of the
  tier.
- Review replication failures and resync or repair workflows that previously
  replaced protected destination content. Such conflicts now fail with the
  existing WORM error and require manual resolution; periodic retries do not
  override the lock.

Known limitations for protected destination versions:

- **Servers started with `--no-compat`.** SSE-S3 objects uploaded in a single
  request can have different ETags on both sites: always if the destination
  runs in this mode, and if the source does, when the client sent no
  `Content-MD5`. Replication then sends the whole object for every metadata
  change. This is rejected for a protected version, so tag changes, retention
  extensions and legal holds do not reach it. Apply them on the destination as
  well. This one concerns only that mode and SSE-S3; the limitations below apply
  in the default mode too.
- **Restored source versions.** After a source version of the default storage
  class was restored from a remote tier, replication sends the name of the tier
  as its storage class, also when the restored copy has expired (issue #229). The
  destination rejects such metadata updates with `InvalidStorageClass`, whether
  or not the version is protected. Setting a storage class for the replication
  target avoids this; otherwise apply the changes on the destination as well.
  Earlier releases also rejected them for unencrypted versions, but accepted them
  for some encrypted and compressed ones by writing the content again.
- **Identical content.** Sending the content of an existing protected version
  again as a replica returns the WORM error (`400`) instead of `412
  PreconditionFailed`. The stored version is unchanged in both cases.
- **Directory objects (`prefix/`).** Replication always sends them as a whole,
  so metadata changes of an existing directory object do not reach the
  destination. For a protected one the status is now `FAILED`; earlier releases
  reported `COMPLETED` without applying the change.

Earlier releases stored the time of a replicated legal hold as the retention
time. Such versions are read as they are and corrected by the next
synchronization. This change adds no configuration or storage-format
migration.

### Replicated deletes

Since issue #195, a replicated delete no longer removes or replaces a
destination version that is still protected by COMPLIANCE, GOVERNANCE or a legal
hold. Earlier releases skipped the check for every delete marked `REPLICA`. The
check looks at the stored version while the object is locked, not at what the
request says about it. It reads the copies on all drives of all server pools
before anything is deleted: if one copy is protected, or the state of the version
cannot be determined, all copies are kept. Other versions of the object are kept
too, even if too few drives have them. It covers the null version, directory
objects, versions whose own deletion still waits to be replicated, and delete
markers that a batch job pulls from a remote bucket. Buckets without Object Lock
skip this check.

A GOVERNANCE version that was deleted on the source with a bypass is rejected as
well, because replication does not send the bypass. A request that sends
`X-Amz-Bypass-Governance-Retention: true` itself still needs
`s3:BypassGovernanceRetention`.

Replicating new delete markers, and deleting delete markers and missing,
unprotected or expired versions, works as before. So do deletes that are not
replicated. With several server pools, a replicated delete of a version now looks
for it in the other pools too, not only in that of the latest version. Earlier
releases reported success and kept the version there. This also applies to buckets
without Object Lock and can read more metadata there.

What to expect on the source after a rejection:

- The destination returns the WORM error (`400`). The source keeps the version
  with its content. It is no longer readable, and a `HEAD` request for the
  version returns `405` with `X-Minio-Replication-Delete-Status: FAILED`. The
  server log and the `s3:Replication:OperationFailedReplication` event report
  the failure too.
- There is no immediate retry. The deletion is sent once more each time the
  scanner visits the version, and when a client lists the object or requests that
  version. It succeeds once the destination version is not
  protected anymore, and then removes the source version as well.

To resolve a failure, decide which side is right. If the version should be
deleted, wait until its retention expires, turn off its legal hold on the
destination, or delete a GOVERNANCE version there with a bypass; the next attempt
then completes. There is no way to undo the deletion on the source: to keep the
object, copy the version from the destination to a new one.

Known limitations:

- The destination also keeps a protected version when a batch replication job
  sends the delete, but the job can still end as complete. Check the versions
  that must be deleted at the destination separately. See
  [issue #268](https://github.com/relvo-labs/granary/issues/268).
- With Object Lock, a replicated delete can fail with `503` for an unprotected
  version that some drives miss, if the others are too few to read it. Earlier
  releases removed what was left of it. The delete succeeds once the version has
  been healed or cleaned up.
- With several server pools, a replicated delete of a version can fail with `503`
  while too many drives of any pool are offline to read the object there, also in
  buckets without Object Lock. Nothing is deleted by mistake. The delete succeeds
  when it is repeated after the pool is back. If the nodes are down too, it waits
  for their locks first, see [below](#several-pools-with-nodes-down).

The destination decides, so upgrade it first. While its servers run different
releases, those that are not upgraded yet still delete protected versions. The
release of the source does not matter. No configuration or storage format changes.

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

## Remote credentials in admin API responses

Since [issue #212](https://github.com/relvo-labs/granary/issues/212), these
admin API responses no longer contain credentials of remote systems:

- `DescribeBatchJob` (`mc batch describe`) returns `**REDACTED**` for the
  secret keys and session tokens of both source and target and for
  notification tokens. Earlier releases redacted only the target credentials
  of `replicate` jobs and the token of `expire` jobs.
- `ExportBucketMetadata` (`mc admin cluster bucket export`) leaves the secret
  key and session token of replication targets empty, as listing the remote
  targets does. Import has always ignored the targets file.
- In both, and in the list of remote targets, `user:password@` in an endpoint
  becomes `**REDACTED**@`. The user name is hidden too, as it may be an API
  token. An endpoint that contains `@` but is not a valid URL is replaced
  completely. Endpoints without credentials are returned unchanged.
- Setting or updating a remote target that cannot be reached returns the same
  error code and HTTP status as before, but the message now names only the
  redacted endpoint and the kind of failure, such as `connection refused` or
  `AccessDenied (HTTP 403)`. The original error text quotes the endpoint URL
  with the user name. Do not parse this message.

Access keys are still returned. Secrets in the path or query of a notification
URL are also still returned; use the `token` field instead.

Stored jobs, running or resumed jobs and bucket replication are unaffected.
To resubmit a job from describe output, put the credentials back first. Do not
rely on an export as a backup of replication target secrets; keep them
separately. Do not copy a redacted endpoint from a response into a new
configuration.

## PutObjectRetention requires its own permission

Since [issue #187](https://github.com/relvo-labs/granary/issues/187), every
`PutObjectRetention` request requires `s3:PutObjectRetention`, as on AWS.
Accounts that hold only `s3:BypassGovernanceRetention` can no longer change
retention.

Removing or shortening an active GOVERNANCE retention, or changing its mode,
requires the `x-amz-bypass-governance-retention: true` header,
`s3:BypassGovernanceRetention` and `s3:PutObjectRetention`. Extending a
GOVERNANCE retention requires only `s3:PutObjectRetention`; the header is then
ignored.

When upgrading, add `s3:PutObjectRetention` to policies of accounts that
change retention but hold only `s3:BypassGovernanceRetention`, and
`s3:BypassGovernanceRetention` to those that weaken GOVERNANCE retention but
hold only `s3:PutObjectRetention`. Deny statements and conditions on either
action now also apply to requests with the header.

For a request that removes the retention,
`s3:object-lock-remaining-retention-days` is now 0. Earlier releases evaluated
a very large number of days. Check policies that use this key:

- Minimum days: a Deny with `NumericLessThan` now also denies removing a
  retention, including an expired one, and an Allow with
  `NumericGreaterThanEquals` no longer allows it.
- Maximum days: a Deny with `NumericGreaterThan` no longer denies removing a
  retention, and an Allow with `NumericLessThanEquals` now allows it. An
  active GOVERNANCE retention still also requires the header and
  `s3:BypassGovernanceRetention`. To deny every removal, add a Deny with
  `NumericEquals` 0.

Such a request has no mode and no date. Conditions on `s3:object-lock-mode`
and `s3:object-lock-retain-until-date` are evaluated twice for it, for each
required action: with the empty mode and zero date (`0001-01-01T00:00:00.000Z`)
that earlier releases used, and with both keys absent. Both evaluations must
allow the request:

- A Deny that matches either form denies removing a retention, for example
  `Null` true or `DateLessThan` a past date.
- Each form must be matched by an Allow. `Null` false, `StringEquals` with an empty
  mode, or `DateLessThan` alone no longer allows it. An Allow with
  `NumericEquals` 0 on `s3:object-lock-remaining-retention-days` matches
  removals. It also matches a new date that expires while the request is
  processed, so it is not limited to removals.

The number of days is calculated from the retain-until date in milliseconds,
as it is stored, and has no upper limit. Earlier releases never evaluated more
than 106752 days (about 292 years), so a higher maximum had no effect. Identity claims with the name of an Object Lock condition key
do not affect `PutObjectRetention`, and `s3:object-lock-legal-hold` has no
value for it, because the request does not change the legal hold.

## Retain-until dates must be storable

Since [issue #193](https://github.com/relvo-labs/granary/issues/193), a
retain-until date is converted to UTC with millisecond precision when it is
parsed, and is rejected with HTTP 400 if the stored form could not be read
back. The latest accepted date is `9999-12-31T23:59:59.999Z`. Earlier releases
accepted a few dates outside this range, and the retention then counted as
expired. This applies to `PutObjectRetention` and to the Object Lock headers of
S3 API writes, including replicas. Dates with a four-digit year in UTC behave as
before, with one exception: the date is cut to milliseconds before the check
that it is in the future, so a date less than one millisecond ahead can now be
rejected with HTTP 400.

An Extract (Snowball) request that ignores errors
(`X-Amz-Meta-Minio-Snowball-Ignore-Errors: true`) can still return HTTP 200
with such a date: every entry is skipped and logged, and none is written.
Check that the objects exist before you delete the source.

Retention that an earlier release stored with such a date is not repaired: it
still counts as expired. Set a new retain-until date on affected versions.

The same applies to a multipart upload that was started with such a date before
the upgrade. Completing it is not rejected, and the retention of the new
version counts as expired. After the upgrade, abort these uploads and start
them again.

A `PutObjectRetention` body with a date but no mode is always rejected with
HTTP 400. Earlier releases took the date `0001-01-01T00:00:00Z` without a mode
as a request to remove the retention.

## SFTP uploads are limited to 625 GiB

Since [issue #207](https://github.com/relvo-labs/granary/issues/207), a file
uploaded over SFTP can be at most 625 GiB (10,000 parts of 64 MiB). Earlier
releases accepted up to 5 TiB, but allocated a part buffer of about 528 MiB for
every active upload; it is now 64 MiB. A larger upload fails with an error, and
an existing object with the same name is kept. Upload larger files through the
S3 API, whose limits are unchanged. SFTP uploads larger than 64 MiB are now
stored in more parts, so their multipart ETags differ from those of earlier
releases. Existing objects are not affected.

## Version IDs in s3:versionid conditions

Since [issue #238](https://github.com/relvo-labs/granary/issues/238),
`s3:versionid` treats all forms of a version ID alike. Its value is the standard
form of the ID that the request selects: a lowercase UUID with hyphens, or
`null`. Requests may still write the ID in other forms, such as uppercase, with
braces or surrounding spaces, or the all-zero UUID for the `null` version.
Earlier releases compared the text of the request, so these forms did not match
a condition for the same version. Identity claims named `versionid` no longer
replace the value.

Without a version ID, the value is still empty, with one exception that already
existed: listing the members of a ZIP archive checks `s3:GetObject` with the
version of the archive that the server reads.

In a few cases, a request with replication permission can write a version other
than the one in the condition value. Earlier releases do the same; see
[issue #237](https://github.com/relvo-labs/granary/issues/237).

When upgrading, check that policies use the standard form. With another form,
such as an uppercase ID, `StringEquals` no longer matches any request, so a Deny
that uses it has no effect, and `StringNotEquals` always matches. Copy the ID
from a version listing, a `HeadObject` response, or the response to a
`PutObject` for which the server generated the ID. Responses to `DeleteObject`,
`DeleteObjects` and `GetObjectTagging`, and to a replicated `PutObject`, which
selects its own version ID, can repeat the form used in the request.

`DeleteObjects` does not remove spaces around a version ID, unlike the other
operations. It still rejects IDs such as `" null "` with `NoSuchVersion`, or
with `AccessDenied` if the policy does not allow deleting that version.

## Object force-delete requires s3:ForceDeleteBucket

Since [issue #199](https://github.com/relvo-labs/granary/issues/199), a
`DELETE` of an object with `x-minio-force-delete: true` (for example
`mc rm --purge --force`) requires `s3:ForceDeleteBucket` on the bucket in
addition to `s3:DeleteObject` on the requested name, and is otherwise rejected
with `AccessDenied`. The request permanently removes every object and version
under the name, but earlier releases checked only `s3:DeleteObject` on the name
itself. Identities with `s3:*` on the bucket, and deletes without the header or
with a false value, are not affected.

Before upgrading, add the permission to restricted identities that use
force-delete:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ForceDeleteBucket",
      "Resource": "arn:aws:s3:::BUCKET"
    }
  ]
}
```

`s3:ForceDeleteBucket` applies to the whole bucket and can't be limited to a
prefix. Together with `s3:DeleteBucket` it also allows force-deleting the
bucket with all its contents. A `Deny` on individual names below the requested
one is still not evaluated.

With bucket federation, the server that receives a request forwards it to the
cluster that owns the bucket before authorizing it, like other S3 requests. The
owning cluster checks the new permission, so upgrade every federated cluster.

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

## Lifecycle expiration keeps protected noncurrent versions

Since [issue #210](https://github.com/relvo-labs/granary/issues/210), the
lifecycle expiration of noncurrent versions checks the retention and legal hold
again shortly before it deletes a version, on all drives and in all pools.
Earlier releases only looked at the drive that was scanned. They permanently deleted a
version that was protected after the scan, or whose protection that drive had
missed. No configuration is needed, but in buckets with Object Lock enabled:

- A version is kept as long as the copy on any drive that can be read shows
  protection. As with [batch expiration](#batch-expiration-keeps-versions-protected-by-object-lock),
  this can take longer than expected if a drive missed the removal of a legal
  hold or governance retention.
- A version is also kept if its state cannot be determined: too few drives can
  be read, the lock metadata on a drive is incomplete or invalid, or the version
  has a retention and the server set with `MINIO_NTP_SERVER` does not answer.
- Deleting many versions of one object takes longer. A batch of up to 1000
  versions is read from all drives and checked before any of them is deleted. If
  versions have a retention, this includes one request to the server set with
  `MINIO_NTP_SERVER`, which can take several seconds if it does not answer. The
  object is locked until the batch is done, so protection cannot be set between
  the check and the deletion, see
  [below](#deletes-lock-the-nodes-that-uploads-use).

One limitation remains: a server that has not yet received the change that
enabled Object Lock for a bucket does not check the versions in it.

If the Object Lock configuration of a bucket cannot be read, none of its
noncurrent versions are deleted. This applies to any bucket. Versions that are
kept are considered again by the next scan, and expire once nothing prevents it.

For any bucket, `s3:ObjectRemoved:Delete` events and `ILMExpiry` audit entries
are no longer sent for noncurrent versions that could not be deleted. Earlier
releases sent them in this case, without any sign of the failure. With several
pools, the deletion has to succeed in all of them. It also counts as failed if a
pool without the version has too few drives online to confirm that; no event
follows later in this case. Receivers can see fewer events than before; those
that remain are for versions that are gone. Failures are written to the server
log. Every version that is kept or could not be deleted shows up with an error in
ILM traces (`mc admin trace --call ilm`), also if the Object Lock configuration
cannot be read. Audit entries
for objects with more than 1000 expired versions now name the right rule for all
of them.

In a cluster with servers of different releases, each server expires the
versions it finds on its own drives. Servers with an earlier release still
delete protected versions and send events for failed deletions until they are
upgraded. Upgrade all servers without delay, or disable rules for noncurrent
versions in buckets with Object Lock until that is done.

## Upgrading with lifecycle rules, tiers or replicated deletions

Several fixes for these features only protect versions completely once all servers are
upgraded, and don't repair what earlier releases left. Follow these steps if objects
have versions and a bucket has lifecycle rules for them, content in a remote tier, or
replicates deletions. The sections about
[lifecycle rules](#lifecycle-expiration-keeps-the-current-version),
[decommissioning](#decommission-keeps-tiered-versions-that-cant-be-moved) and
[healing](#healing-keeps-the-cleanup-records-of-a-tier) have the details.

1. Disable lifecycle rules with `NoncurrentVersionExpiration`,
   `ExpiredObjectDeleteMarker` or `DelMarkerExpiration`. If that isn't possible, don't
   delete the latest version of an object by its version ID until step 3 is done.
2. Don't decommission or rebalance pools, and don't replace drives or heal objects.
3. Upgrade all servers.
4. If objects with tiered versions were healed, or moved to another pool, by an earlier
   release, [find and repair wrong delete markers](#find-and-repair-wrong-delete-markers).
5. Enable the rules again.

## Lifecycle expiration keeps the current version

Since [issue #292](https://github.com/relvo-labs/granary/issues/292), rules for
noncurrent versions no longer apply to the current version of an object, with the
exceptions below. Earlier releases could delete it permanently, or move it to a
tier. This could happen in buckets with versioning and a rule for noncurrent
versions, in two cases:

- The latest version was in a remote tier and was deleted by its version ID.
  Until its content is removed from the tier, the server keeps an internal
  record, which the scanner took for a newer version. The version before it is
  the current one again, but was treated as noncurrent.
- The newer versions of an object were deleted between the scan and the
  expiration, or the scanned drive had missed their deletion. This doesn't need
  a tier. Only the deletion is prevented in this case: the version can still be
  moved to a tier, where it stays readable.

Versions whose deletion waits to be replicated are described
[below](#while-a-deletion-waits-to-be-replicated).

No configuration is needed. **Versions that were already deleted do not come
back**, and if their content was in a tier, it was removed there, too. Restore
them from a replica or a backup. Objects can be affected if all of this applies:

- The bucket has or had a rule with `NoncurrentVersionExpiration`.
- Requests that deleted the latest version by its ID were sent, by clients or by
  replication.
- The object returns 404, or an older delete marker is its latest version, and no
  request explains that. `mc ls --versions` shows what is left.

If audit logs or bucket notifications are stored, look for an `ILMExpiry` entry,
or an `s3:ObjectRemoved:Delete` event with the user agent
`Internal: [ILM-Expiry]`, for a version that had no newer one at that time. The
metadata of the object doesn't show what was deleted.

Rules can apply at another time than before:

- A noncurrent version expires, or is moved to a tier, by the age of the next
  newer version that still exists. If a tiered version between them was deleted,
  this is later than before. `NewerNoncurrentVersions` retains the configured
  number; one version less could be left before.
- Rules for the current version apply at once. Before, they waited until the
  record of the deleted version was gone.
- Before a noncurrent version is deleted, it is read from all drives, with the
  object locked, and only deleted if a newer version exists. This is now done for
  all buckets, as described [above](#lifecycle-expiration-keeps-protected-noncurrent-versions)
  for those with Object Lock. Each drive reads the metadata of an object once for
  up to 1000 versions. A version is kept for the next scan if too few drives can
  be read to tell. If all drives can be read, but have missed different versions
  of the object, it can be kept until the object is healed. ILM traces show
  versions that are kept because they are the current one.

Each server expires the versions it finds on its own drives, so the current
version can be deleted until all servers are
[upgraded](#upgrading-with-lifecycle-rules-tiers-or-replicated-deletions).

### While a deletion waits to be replicated

Since [issue #294](https://github.com/relvo-labs/granary/issues/294), this also
applies if the latest version was deleted by its version ID in a bucket that
replicates such deletions. Until all targets have confirmed the deletion, for
example because one is offline, the version can't be read anymore, but is still
stored. Earlier releases took it for a newer version, and permanently deleted the
version below it. With `DelMarkerExpiration`, which should only apply if the
latest version is a delete marker, they deleted all versions. Once the deletion
was replicated, nothing was left of the object.

Such a version, or delete marker, now has this effect on lifecycle rules:

- It makes no other version noncurrent. The version below it is kept as the
  current one, and older versions expire or are moved to a tier by the age of the
  next newer version that isn't being deleted. This can be later than before, and
  never earlier.
- `NewerNoncurrentVersions` doesn't count it, and so retains the configured number.
- Rules for the current version wait until it is gone, as before. This includes
  `ExpiredObjectAllVersions` and now also `DelMarkerExpiration`. They could
  otherwise remove it before the deletion is replicated.
- It doesn't expire itself as long as the bucket has replication rules for the
  object, as before. The scanner keeps repeating the replication.

If the replication rules were removed in the meantime, the deletion never
completes by itself. The version below is then kept, and rules for the current
version don't apply, until the version is deleted by its ID once more.

This applies to the scanner, and to everything else that evaluates lifecycle rules:
`GET` and `HEAD` requests, listings, healing of replaced drives, decommissioning and
rebalancing. Decommissioning and rebalancing didn't move a version that they took for
expired, so it could be lost together with the source. Further changes:

- The version below can be read by its version ID while the deletion is pending.
  Before, it could return 404 as if it had expired. For this, a `GET` or `HEAD`
  request with a version ID reads the metadata of the object from each drive once
  more, but only if the version seems to have expired. Other requests read as much as
  before.
- Expiration that was requested in one of these ways is checked again with the object
  locked. The version, or all versions, are kept if the latest version was deleted in
  the meantime and this is not replicated yet, or if a version is not noncurrent
  anymore. ILM traces show this. If drives have missed different changes, a version can
  be kept until the object is healed.
- Batch expiration skips objects whose latest version is in this state, and logs their
  names. The job can still end as complete, as its status doesn't mention them. Look for
  them in the server log, and run the job again after the deletion is replicated.
  Before, a rule of type `deleted` removed all their versions. `retainVersions`
  doesn't count such versions. If the latest version is deleted after the job has
  listed the object, the versions below are kept and the job reports them as failed.
  Start it again after the deletion is replicated.
- Batch replication to a server that isn't MinIO copies the version below such
  a version, as it is the current one. Before, it skipped the object. Jobs with a filter
  for tags or metadata are an exception. As before, they send every version that
  matches, and delete the object at the target for a version in this state, in any
  order. See [issue #208](https://github.com/relvo-labs/granary/issues/208).

Deletions by users and by replication work as before. Some things are not covered:

- Until all servers are
  [upgraded](#upgrading-with-lifecycle-rules-tiers-or-replicated-deletions), an older
  one can still delete the version below.
- Drives that an earlier release healed can have the delete marker without this state,
  see [below](#state-of-replicated-delete-markers).
- Healing doesn't restore an object version in this state on a replaced drive. If its
  content is in a tier, the drive gets a delete marker in this state instead. Moving it
  to another pool does the same. The version below is kept in all cases, but the content
  can stay in the tier after the deletion is complete.
- `ExpiredObjectAllVersions` and `DelMarkerExpiration` don't check other changes again
  before they delete all versions. This is tracked in
  [issue #261](https://github.com/relvo-labs/granary/issues/261).

## Deleting all versions keeps nested objects

Since [issue #209](https://github.com/relvo-labs/granary/issues/209),
lifecycle and batch expiration of all versions, decommissioning and
rebalancing delete exactly the named object. Earlier releases also deleted
all objects nested below its name, such as `a/b` for `a`. Force delete still
deletes everything below the given name. Drives that fail or are offline are
handled as before. This has some consequences:

- On each drive the metadata of the object is removed first, then its data.
  If the server stops in between, or a drive fails, data files can be left on
  the drive. No version refers to them and nothing removes them later, so they
  take up space. The same applies to data directories that the metadata on
  that drive doesn't refer to, for example because it is damaged. They are
  kept, since they may belong to another object.
- Listing an erasure set doesn't descend into an object, so `a/b` in the same
  erasure set as `a` is only found once `a` has been moved. A decommission
  then ends as failed and has to be started again to move the rest. A
  rebalance can end as completed while `a/b` remains in the source pool. It
  stays readable, and the next rebalance considers it again. This is tracked
  in [issue #222](https://github.com/relvo-labs/granary/issues/222).

## Background cleanup keeps nested objects

S3 allows an object `a` next to `a/<uuid>`. On the drives, the latter is stored
below the directory of `a`, where the data directories of `a` also have UUID
names. Since [issue #251](https://github.com/relvo-labs/granary/issues/251), the
cleanup of abandoned data, which is part of scanning and healing, no longer
removes such objects. A directory is only removed if it has nothing but object
data in it. If it has anything else, such as a symbolic link, or can't be read,
it is kept, so some abandoned data may continue to take up space.

One gap remains: an object that is written to `a/<uuid>` just between this check
and the removal, which is usually a very short time, can still be removed along
with abandoned data of the same name. Earlier releases always removed it.

Objects in the early `xl.json` format are not covered. Deleting or overwriting
one can still remove objects nested below its name; see
[issue #255](https://github.com/relvo-labs/granary/issues/255).

## Repeated bucket creation keeps existing settings

Since [issue #205](https://github.com/relvo-labs/granary/issues/205), `PUT`
bucket requests with `x-minio-force-create: true` no longer reset an existing
bucket to default settings. They still return HTTP 200 and create missing
volumes, but keep the stored settings and ignore an object lock request. To
get default settings, delete and recreate the bucket.

- Only a bucket without any stored settings, such as one from a very old
  release that was never configured, is initialized as requested.
- If the stored settings cannot be read before the creation, the request fails
  with HTTP 500. No volumes have been created then and the settings keep their
  values, but settings in legacy files may already have been migrated to the
  current format.
- If the drives of several pools disagree about whether there are settings, the
  request can fail with HTTP 503 instead of replacing any. Volumes may have been
  created by then. Repeat the request.
- With site replication, creating a bucket again sends the peers its stored
  object lock state, not the requested one. An existing default retention and
  excluded versioning prefixes are kept. As before, peers take over the
  creation time and enable versioning.
- With site replication, a force create reads the settings a second time after
  the creation. If that fails it returns HTTP 503 and does not contact the
  peers. Missing volumes may have been created by then; the settings are
  unchanged. Repeat the request to complete it.
- Metadata import skips a bucket, and reports it as failed, if its settings
  cannot be read after it was created or found to exist.
- Importing an object lock configuration also enables versioning if the bucket
  does not have it. An archive cannot suspend versioning together with it.
- With bucket federation, a failed DNS update after a force create no longer
  deletes the bucket. Repeat the request with the header to register it.

## Protected folder markers are kept

A folder marker is an object whose name ends with `/`. Writing one
replaces its `null` version, also in a versioned bucket. Only fan-out `POST`
requests add a version there, unless versioning excludes folders. Since
[issue #177](https://github.com/relvo-labs/granary/issues/177), this no longer
replaces a marker that is under COMPLIANCE or GOVERNANCE retention or legal hold:

- Creating the folder again, which is a write without content, still succeeds, so
  repeated `mc mirror` runs and archive extractions keep working. The stored
  marker does not change: metadata, tags, retention and legal hold of the request
  are ignored, although they still have to be valid and permitted. The response
  has the ETag of the stored marker, but no checksum. There is no event and no
  replication.
- Writing content is rejected with the usual error for protected objects (HTTP
  400, `InvalidRequest`). This includes copying a marker that has content onto
  itself to change its metadata. `X-Amz-Bypass-Governance-Retention` has no
  effect on ordinary writes of a marker.
- If the stored marker cannot be read, nothing is written and the request fails.
- If versioning excludes folders in a bucket with Object Lock, which only an import
  of bucket settings can do, fan-out requests check the marker before they lock it.
  They can still replace one that is protected at the same moment
  ([issue #285](https://github.com/relvo-labs/granary/issues/285)).

A lifecycle rule can expire a protected marker by adding a delete marker, which
hides the folder without removing the protected version. Creating the folder
again then succeeds, but the folder stays hidden until the protection ends and it
is created again, or the delete marker is removed.

To change the marker, use the retention, legal hold and tagging requests, or wait
until it is no longer protected. Markers without protection are written as before.
The rules apply to `PUT`, `POST`, copies, archive extraction, multipart uploads,
FTP, SFTP and batch replication from a remote source. The
[stored name](#stored-names-of-directory-objects-are-rejected) of a marker can't
be used instead. For replicated writes, see
[above](#replication-into-object-lock-protected-versions).

## Default retention applies to uploads with legal hold and POST

Since [issue #198](https://github.com/relvo-labs/granary/issues/198), an S3
upload that does not name a retention gets the default retention of the bucket,
as on AWS. This includes FTP and SFTP. Earlier releases did not apply it to:

- uploads with a legal hold, `ON` or `OFF`. The legal hold is stored in addition
  to the default retention;
- ordinary `POST` (form) uploads
  ([issue #144](https://github.com/relvo-labs/granary/issues/144)). The form
  still cannot set a retention or legal hold itself. Fan-out `POST` requests
  follow the first rule;
- any upload while the server set in `MINIO_NTP_SERVER` did not answer. If the
  default retention applies, such uploads are now rejected with HTTP 400
  (`InvalidRequest`), so repeat them later. Two cases need attention. An Extract
  (Snowball) request that ignores errors still returns HTTP 200, but does not
  write these entries; check that the objects exist before you delete the source.
  Permitted replicas that are written with `POST` are rejected too. Bucket and
  site replication do not use `POST`, so they are not affected.

No additional permission is required. An explicit retention still takes
precedence, and bucket and site replication only keep the lock of the source.
Buckets without a default retention behave as before. Batch replication that
pulls from a remote source is not covered; see
[issue #208](https://github.com/relvo-labs/granary/issues/208).

Consider this when upgrading:

- Objects that are already stored do not get a retention. To protect them, use
  `PutObjectRetention`. The same applies to a multipart upload that was started
  with a legal hold before the upgrade and is completed afterwards.
- Releasing the legal hold no longer makes such an object deletable: its version
  is protected until the default retention ends. Jobs that upload with legal hold
  `OFF` or by `POST` and then delete or replace that version, for example to clean
  up temporary files, are now rejected. Use a bucket without a default retention
  for them. Under GOVERNANCE, `s3:BypassGovernanceRetention` with the
  `X-Amz-Bypass-Governance-Retention: true` header also allows it.
- Folder markers created by `POST` are now protected, too. See
  [above](#protected-folder-markers-are-kept).
- Batch replication to a remote target does not mark its uploads as replicas. As
  before, an object without a lock gets the default retention of the target
  bucket. This now also applies to objects that only have a legal hold.

## Tag conditions apply to the tags that are stored

Since [issue #197](https://github.com/relvo-labs/granary/issues/197),
`s3:RequestObjectTag/<key>` and `s3:RequestObjectTagKeys` are evaluated against
the tags that an upload or copy stores. Earlier releases could store tags that
the policy had not seen. Some requests that used to succeed are now rejected:

- `PutObject` and `CreateMultipartUpload` accept `x-amz-tagging` as a header or,
  for example in presigned URLs, as a query parameter. The policy now also sees
  the query parameter, so it can deny such a request, or allow one that needs a
  tag.
- More than one `x-amz-tagging` value is rejected with HTTP 400 (`InvalidTag`),
  unless the header and the query parameter have the same value once each. Tags
  in the query must now be valid, like those in the header. Tags that can't be
  decoded are rejected wherever they are in the value, not only at its end.
- When an archive is extracted, each entry is authorized with the tags in its own
  PAX records, which must be valid. As before, `x-amz-tagging` of the request
  itself is ignored, and entries with errors are skipped if the request asks for
  that, but a denied entry fails the request. Before that, the request needs
  `s3:PutObject` for the prefix it extracts to, without any tags. If a policy
  only allows uploads with certain tags, allow this prefix separately. Otherwise
  the whole request is rejected with HTTP 403.

`CopyObject` uses `x-amz-tagging` only with `x-amz-tagging-directive: REPLACE`.
Without it the request succeeds, but the value is now ignored, and the tags of
the source are kept, also with `x-amz-metadata-directive: REPLACE`. Clients that
relied on the metadata directive to set tags have to add the tagging directive.

Tags that are already stored do not change, nor do those of multipart uploads
started before the upgrade. If policies or lifecycle rules depend on tags, check
the tags of existing objects.

## POST policies must allow the fan-out list

Since [issue #196](https://github.com/relvo-labs/granary/issues/196), a form with
an `x-minio-fanout-list` field, even an empty one, is rejected with HTTP 403
(`AccessDenied`) unless its signed policy has a condition for that field, as for
other form fields. Earlier releases ignored the policy for this list, so a form
limited to one key prefix could write any key that its signer may write. The
field can appear only once, except with the setting described below. Forms
without it are not affected.

To allow fan-out, add a condition to the policy before signing it:

```json
["starts-with", "$x-minio-fanout-list", ""]
```

- This allows **any list, and therefore any key**. The conditions for `$key`,
  `$content-type`, metadata and so on apply only to the form fields, not to the
  entries. What remains are the permissions of the signer:
  `s3:PutObjectFanOut` and `s3:PutObject` for every key. Do not give such a form
  to someone who may not use all of them.
- Use `eq` with the complete list to allow only certain keys. It is compared byte
  by byte, including line breaks. `starts-with` with a longer value is not a
  restriction, because more entries can follow it.

`PutObjectFanOut` of minio-go signs its own policy without this condition, and
its `PostPolicy` type has no method to add it. For such clients, set
`MINIO_API_POST_FANOUT_WITHOUT_POLICY=on` on every server and restart. Any other
value means off. **With this setting, everyone who has a signed form without
the condition can again write all keys that its signer may write with fan-out.**
If you use it, deny `s3:PutObjectFanOut` to accounts that sign forms for others.
Such a form can also repeat the field. If the policy has a condition, it still
applies, and the field can appear only once.

minio-go also sends no `Content-Length` with `PutObjectFanOut`. As in earlier
releases, the server rejects this with HTTP 400 (`EmptyRequestBody`), so the
function only works through a proxy that buffers requests.

Two more changes apply with and without the setting
([issue #175](https://github.com/relvo-labs/granary/issues/175)):

- One entry of the list can have at most 32 KiB of JSON. This is enough for the
  longest key, ten of the longest tags and 2 KiB of metadata with the escaping
  that JSON encoders commonly use. A larger entry is rejected with HTTP 400
  (`MalformedPOSTRequest`). The limits of 1000 entries and 20 MiB for the form
  fields are unchanged.
- Expired forms are rejected before the list is decoded, and each entry is only
  decoded after the ones before it are authorized. A form with several problems
  can therefore fail with HTTP 403 (`AccessDenied`) instead of 400. As before,
  nothing is written if any entry is invalid or not allowed.

## Encryption conditions of POST uploads include the bucket default

For form uploads, conditions on `s3:x-amz-server-side-encryption` and
`s3:x-amz-server-side-encryption-aws-kms-key-id` are evaluated against the
encryption that is used: the form fields or, if there are none, the default
encryption of the bucket or server. AWS looks only at the request. HTTP headers
and query parameters do not count. In a bucket with default encryption:

- A `Deny` with `Null` true for `s3:x-amz-server-side-encryption`, which is meant
  to enforce the form field, does not match, and the upload is stored with the
  default encryption.
- A `Deny` on the value `aws:kms` also rejects forms without encryption fields if
  the default is SSE-KMS.

## Stored names of directory objects are rejected

A directory object, whose name ends with `/`, is stored under a name that ends
with `__XLDIR__` instead. Since
[issue #269](https://github.com/relvo-labs/granary/issues/269), requests can no
longer use such names. They fail with HTTP 400 `XMinioInvalidObjectName`,
whether the object exists or not, and also for users that no policy restricts.
Deleting multiple objects reports the error for the key and deletes the others.
A force delete is also rejected if any path element of the name ends that way.
Listings with such a prefix only return names that start with it.

Batch replication from another S3 server doesn't write objects with such names,
and logs an error for each. If the job retries, its final counts and status can
be wrong, see [issue #268](https://github.com/relvo-labs/granary/issues/268).

With `x-minio-extract`, files in a ZIP archive whose name ends with `__XLDIR__`
can no longer be read individually. Download the archive instead.

Existing data stays available, use `foo/` instead of `foo__XLDIR__`. Content
that was uploaded under the stored name with server-side encryption is an
exception, but unless it is empty it could not be read before either, by
either name. Unfinished multipart uploads with such a name can no longer be
completed or aborted, and are removed by the cleanup of stale uploads. Upgrade
all servers, since earlier releases still accept these names.

## Deletes lock the nodes that uploads use

Since [issue #263](https://github.com/relvo-labs/granary/issues/263), deletes and
other changes of an object exclude uploads, healing and metadata updates of the
same object in all deployments. They used to lock different nodes, or different
lock tables on a single node, if there are

- several pools, or
- one pool with erasure sets on different nodes, such as 32 nodes with 16 drives
  per set.

There, a delete could remove a version whose retention or legal hold had just
been stored. Other deployments are not affected and take the same locks as
before.

- The previous locks are still taken, so servers of both versions can run during
  a rolling upgrade. The protection is complete once all servers are upgraded.
- Deletes, copies, and with several pools also tag, retention, transition and
  restore requests, take one more lock for every other group of nodes that stores
  the object. These locks are taken at the same time, which adds one network round
  trip. They are taken one after the other if some of the groups have nodes in
  common. The timeout for getting a lock is for all of them together.
- Deletes now also wait for conditional uploads of the object that are in progress,
  as they always did with a single erasure set. With several pools, the changes
  listed above do so too. With one pool, deletes also wait for downloads.
- If a request can't get all locks, it releases those it has and tries again later,
  first after about 0.2 seconds, then up to 5 seconds apart, until the timeout.
  With several pools, this can delay downloads and uploads of the same object, see
  below. Other objects are not affected.
- A bulk delete with one pool processes the objects of each group of nodes
  separately, so some can be deleted while others fail with a timeout.
- With one pool whose erasure sets are on different nodes, copying to another
  object locks the destination when it is stored, like an upload, and no longer
  while the source is read.

### Delays while requests wait for a lock

With several pools, a request that waits for the lock of an object holds some of the
locks for a short time whenever it tries again. Downloads and uploads of this object
have to wait meanwhile. How long depends on the number of waiting requests for the
object, on how often new ones arrive, and on how fast the nodes answer. These are the
longest waits of single downloads and uploads in simulations of 4 minutes with two
pools:

| Requests for the same object | Nodes are down | Nodes don't answer | Single node |
| --- | --- | --- | --- |
| 1 waiting | up to 2 s | 2 s | 0.1 s |
| 16 waiting | up to 2 s | 3 min | 4 s |
| 64 waiting | up to 2 s | 4 min | 14 s |
| 200 waiting | up to 2 s | 4 min | 1 min |
| a new one every 0.3 s | up to 2 s | 4 min | 1.5 min |

- *Nodes are down*: half of the nodes of a set in the other pool refuse connections,
  and the others answer within 1 ms. More than 98% of the downloads and uploads took
  less than a second. In 72 more runs, the longest wait was 5 seconds. If the nodes
  need 5 ms to answer, it can be 12 seconds with 200 waiting requests.
- *Nodes don't answer*: they still have a connection, but don't reply, so every try
  takes a second. With 16 waiting requests, half of the downloads took 3 seconds or
  more. With a new request every 0.3 seconds, it was more than 1.5 minutes. This ends
  when the servers give up the connection, usually after 20 to 30 seconds. If a node
  keeps it alive without handling locks, it lasts until the requests time out.
- *Single node*: a deployment with several pools on one node, while a conditional
  upload of the object is in progress. With 200 waiting requests, half of the
  downloads took 7 seconds or more.

### Several pools with nodes down

With several pools, deletes, copies and changes of tags, metadata, retention, legal
hold, transition or restore need the lock of the object in every pool, even if only
one pool has the object. In each pool, the nodes of the erasure set that the object
name belongs to have to grant it. If half or more of them are down, for example two
of four, the request waits and then fails with a timeout. Nothing is changed. The
wait is up to 5 minutes for single deletes, transitions and restores, and up to 10
minutes for the others. It can become longer after repeated timeouts.

If those nodes are in

- the first erasure set of the first pool, these requests timed out before as well.
- the erasure set that has the object, they failed before because of missing
  drives. Only deleting all versions at once and forced deletes of a prefix
  reported success, without the nodes that were down.
- any other erasure set, **these requests worked before and fail now**. Exceptions
  are batch expiry, and restoring an object in the first pool. They failed before.

For a copy, this applies to the destination. Copies to a new name already failed
before if too few drives of one of the pools were left to read from. Uploads,
multipart uploads and downloads work or fail as before, apart from the delays
described above. Deletes and changes work again once more than half of the nodes
are back.

Deletes of files that Granary stores for itself, such as those of IAM users, take
the same locks as before.

## Reads keep versions that are being uploaded

Earlier releases could lose an upload that they reported as successful. The drives
of an erasure set don't store a version at the same instant. A request that read
the object in between took the version for what is left of a broken one, and removed
it from all drives, even under retention or legal hold. It could also remove the
complete version before it (issue #283). This concerns

- deployments with several server pools, for any request that reads the object
  meanwhile: downloads, `HEAD`, or another upload of the same object
- deployments with one pool for a few requests that don't lock the object where it is
  stored: S3 Select if the erasure sets are on different nodes, some listings, such
  as with `max-keys=1` and the name of the object as prefix, and copies of an object
  to itself.

Only requests that have locked the object where it is stored remove such a version
now. Others leave it, and have it healed in the background, usually within seconds.
Healing waits for uploads, and only removes the version if it is really broken. This
includes pools that are decommissioned, or for which that failed or was canceled.
Nothing is repaired there, as before. Decommission and rebalance remove a broken
version themselves and go on with the others. If the object has other versions, they
are moved, but the first decommission can end as failed because it still finds them
in the old pool. Nothing is lost. Start the decommission again to complete it.

A version can also stay broken, for example if drives go offline during an upload.
In versioned buckets, a request for the latest version then could remove the complete
version before it instead, even under retention or legal hold. This also concerned
deployments with one pool (issue #284). Now a version is only removed after all
drives were asked for that version, and too few have it. If any drive can't answer,
nothing is removed, and a decommission fails as it did before. Repeat it when all
drives of the pool are online.

- A dry run of healing no longer removes broken versions. It reports them, and
  objects that can't be repaired, as healing would.
- While a version is being stored, or until a broken one is healed, requests can
  fail with `503 SlowDownRead` where they returned `404` before. This includes an
  upload, which reads the tags of the existing object first. Repeat the request, as
  SDKs do.
- `mc admin heal` also lists objects in pools that are decommissioned, to remove
  broken versions there.
- A heal request of the admin API with `nolock` no longer removes broken versions.
- **Versions that were lost before the upgrade don't come back.** Compare important
  objects with their source or a replica, above all if you have several pools or had
  drives offline during uploads, and upload what is missing again. Servers that are not
  upgraded yet can still remove versions.

## Moving objects between pools keeps tags, Expires and ETag

Before [issue #281](https://github.com/relvo-labs/granary/issues/281), a rebalance
or a decommission removed the tags and the `Expires` header of every object
version it moved, unless its content was in a remote tier. Policies that deny access by
`s3:ExistingObjectTag` no longer applied to these objects, and lifecycle rules
with a tag filter didn't select them. Multipart objects that are encrypted or
compressed also got another ETag. Versions are now stored in the other pool as
they were. Versions whose deletion still
[waits to be replicated](#while-a-deletion-waits-to-be-replicated) are moved as delete
markers that wait for the same.

- An upgrade doesn't bring back what was lost. A version doesn't show whether it
  had tags. If a pool was rebalanced or decommissioned before the upgrade, compare
  the tags of all versions with a replica, a backup or the records of the
  application. `mc tag list --version-id` and `mc stat --version-id` show the
  current state.
- **If the bucket is replicated, export the tags of the replica first** and set
  them again on the source. While they are missing on the source, every change of
  the version that is replicated removes them from the replica as well. This
  includes a resync and changes of retention or legal hold, so do those afterwards.
- Set missing tags again with `mc tag set --version-id`.
- `Expires` can only be set by copying the object to itself with new metadata. This
  replaces all metadata: also send everything that should be kept, such as
  `Content-Type`, user metadata, encryption, retention and legal hold. If
  versioning is enabled, the copy is a new version and becomes the current one. A
  multipart object gets another ETag. The previous ETag can't be restored.
- An `Expires` value that isn't a valid HTTP date, such as `0`, is still removed.
  It was never returned to clients.

**Stop changing objects while a pool is rebalanced or decommissioned.** Uploads,
deletes, and changes of tags, retention or legal hold that are made meanwhile can
still be lost or undone, although the request was successful. This is tracked in
[issue #277](https://github.com/relvo-labs/granary/issues/277) and
[issue #230](https://github.com/relvo-labs/granary/issues/230).

## Deleting a bucket with Object Lock on several sites

With site replication, a bucket that is deleted on one site is also deleted on
the others. Since [issue #213](https://github.com/relvo-labs/granary/issues/213),
a site keeps such a bucket if Object Lock is enabled and the bucket has any
version or delete marker, protected or not. It also keeps it if it cannot read
the bucket settings. Earlier releases deleted the bucket with all its versions,
for example if it was still empty on the site where it was deleted. They still
do so when asked by a newer release, so upgrade all sites. Buckets without
Object Lock are deleted as before.

The sites then differ until this is resolved. `mc admin replicate status`
reports a mismatch for the bucket: some sites have it, others have marked it as
deleted. The deletion is tried again about every 30 seconds by one of the sites
that have deleted the bucket. With more than two sites, this is not always the
one that received the request to delete it. That site logs `unable to delete
bucket` with the name of each site that kept it, and the latter log `Bucket not
empty`. Other buckets are not affected.

First find out which site is right, then:

1. Save the bucket policy, default retention and other settings of the bucket
   that was kept.
2. Create the bucket again, with Object Lock, on a site that deleted it. This
   is also needed to delete the bucket everywhere: versions deleted before that
   are no longer listed, but wait for the other site and keep the bucket from
   becoming empty.
3. Wait until the objects are replicated, and check the settings on all sites.
   The settings of the bucket that was kept are copied to the new one, usually
   within a minute. If a site runs a release without the fix for issue #272,
   creating the bucket can still reset settings such as the policy and the
   default retention everywhere. The protection of existing versions does not
   change. Apply the saved settings again if necessary.
4. To delete the bucket after all, delete all versions once their protection
   allows it, then delete the empty bucket.

## Repairing bucket settings on several sites

If a setting of a bucket differs between sites, site replication copies it from
the site that changed it last. Since
[issue #272](https://github.com/relvo-labs/granary/issues/272), a site that has
not changed the setting since its bucket was created is never the source.
Before, a new bucket could remove the policy and the default retention from the
other sites. This applies to the policy, tags, encryption, quota, versioning,
Object Lock settings and replicated lifecycle expiry rules.

- Removing a policy, tags, encryption or quota is now also copied to a site that
  was not available at that time. Before, tags, encryption and quota came back
  from that site.
- Object Lock settings are now also sent to other sites, not only fetched by
  them. A newer change of the default retention applies to all sites, including
  a shorter one or its removal. An empty or older setting does not replace one
  that was changed, and Object Lock itself is never disabled.
- If no site has changed a setting since the bucket was created, existing
  settings are not replaced, even if the sites differ. A site that has no
  versioning or Object Lock settings at all, for example because the server
  stopped while creating the bucket, adds them from another site. It does not add
  Object Lock if versioning is suspended or excludes prefixes there, and logs
  this. A missing policy, tags, encryption, quota or lifecycle rule is not added,
  because it may have been removed.
- Adding a site now also sends the Object Lock settings of existing buckets
  immediately, not only with the next repair. Object Lock without a default
  retention that was not changed since the bucket was created does not replace a
  retention on another site.
- Object Lock settings are not repaired on a site where versioning of the bucket
  is missing, suspended or excludes prefixes. The site that tries it logs this.
  Missing versioning is added by the site itself, and Object Lock follows with
  the next repair. In the other cases enable versioning without exclusions.
- Importing bucket metadata sends only the imported settings to other sites.
  Before, all settings of the bucket were sent and replaced later changes there.
  Imported Object Lock settings are sent with the versioning of the bucket, which
  they need, but this does not replace a later change of versioning. Object Lock
  settings without a retention in the file remove the default retention of the
  bucket **on all sites**. Check the file before you import it.
- If two sites changed a setting at exactly the same time, all sites choose the
  same one.
- Before the upgrade, check that the policy, tags, encryption, quota and Object
  Lock settings of each bucket are the same on all sites. Older releases can
  leave a time that looks like a setting was changed or removed later than it
  was. Settings that only another site has could then be removed or replaced
  there.
- Upgrade all sites. An older release still uses the old rules for its own
  repairs, and does not report when it removed tags, encryption or quota.

## Decommission keeps tiered versions that can't be moved

Before [issue #286](https://github.com/relvo-labs/granary/issues/286), a
decommission counted a version whose content is in a remote tier as moved even if
that failed, for example because the other pools had no space or too few drives
online. It then removed the version from the source, and the object was lost
although its content was still in the tier. Now the move is tried three times like
for other versions. If it still fails, it is counted as failed, the object stays in
the source and the decommission ends as failed.

- Correct the cause, then start the decommission again with
  `mc admin decommission start`. A failed decommission also starts again some
  minutes after a restart of the server. Don't remove a pool before its
  decommission is complete.
- Starting it again works also if a server has drives in several pools
  ([issue #289](https://github.com/relvo-labs/granary/issues/289)). Before, it could
  fail with `Storage resources are insufficient for the write operation
  .minio.sys/config/`.
- Repeating a decommission or a rebalance no longer removes delete markers that were
  already moved. Before, a deleted object could be read again afterwards. The
  replication state of the marker in the other pool is kept, so a marker can be sent
  to another site once more. If the other pool can't be read, the source is kept: a
  decommission counts a failure, and a rebalance logs the error.
- If the other pool has a different version with the version ID of a delete marker, a
  decommission fails and the source is kept, also when it is repeated. The log has the
  pool and the version ID. This is not expected. Compare both versions and decide which
  one to remove.
- **Don't upload objects again before the repeated decommission is complete** if
  their bucket has no versioning or it is suspended. The older content that is still
  in the source can replace the new one, see
  [issue #230](https://github.com/relvo-labs/granary/issues/230).
- If a tiered version was stored on some drives only, listings of versions can show
  additional delete markers for it. They are records for the cleanup of the tier and
  don't hide the object.
- Versions that were lost before the upgrade don't come back. If a pool was
  decommissioned that had tiered objects, compare them with a replica, a backup or
  the records of the application, and keep the content of the tier until then.

### Deleted versions whose content is still in a tier

When a tiered version is deleted, a record of its content stays in the pool until the
scanner has removed the content from the tier. Before
[issue #288](https://github.com/relvo-labs/granary/issues/288), a decommission or a
rebalance created a delete marker in the other pool for it. This hid older versions,
and the content stayed in the tier. With a lifecycle rule for noncurrent versions, the
version before the deleted one could also be lost. Now the content is removed from the
tier before the object is removed from the source, unless another version uses it.

- If this fails, for example because the tier can't be reached or some drives are
  offline, a decommission counts a failure, keeps the object in the source and ends as
  failed. The versions of the object are moved nevertheless. Start the decommission
  again when the tier is available. A rebalance logs the error and leaves the whole
  object in its pool, where the scanner tries it again.
- **If a tier is offline, make it available before you start a decommission or a
  rebalance.** Each object with such a record tries to reach the tier, so many of them
  can slow it down.
- A decommission also fails if the tier was removed from the configuration. Add it again
  with the same name and target, then start the decommission again.
- **Delete markers that were created by earlier releases are not repaired**, and
  lifecycle rules can delete the older version below them. See
  [how to find and repair them](#find-and-repair-wrong-delete-markers).

**This does not make a decommission safe.** It can still lose versions or changes,
see [issue #204](https://github.com/relvo-labs/granary/issues/204),
[issue #230](https://github.com/relvo-labs/granary/issues/230) and
[issue #277](https://github.com/relvo-labs/granary/issues/277).

## Healing keeps the cleanup records of a tier

When a tiered version is deleted, its drives keep a record until the scanner has
removed the content from the tier. Before
[issue #290](https://github.com/relvo-labs/granary/issues/290), healing stored this
record as a delete marker, for example on a replaced drive. An object whose older
version is still valid could then return 404, and healing it again could replace the
record on all drives, so that the content stayed in the tier. This didn't need several
pools or a decommission. Now all ways to heal restore the record as it was.

- Lifecycle rules, replication and batch jobs no longer take the record for a delete
  marker when objects are listed, when a bucket is walked through or when a replaced
  drive is healed. Before, valid versions could expire, and the object could be
  deleted at the destination of the replication.
- An older server still writes delete markers to its own drives and can hide an object.
  It doesn't change the records on the drives of
  [upgraded](#upgrading-with-lifecycle-rules-tiers-or-replicated-deletions) servers. The
  storage format is the same, and older releases can read the records.
- **Don't delete an entry whose storage class is the name of the tier.** Listings of
  versions also show the records as delete markers, in this way. They disappear after
  the cleanup, and deleting one leaves the content in the tier. The storage class of
  delete markers is not part of the S3 API, so many clients don't show it. Look at the
  XML of the response to `GET /bucket?versions`.

### Find and repair wrong delete markers

Earlier releases left a delete marker in place of a record when they healed an object, or
moved it to another pool. Such an object can't be read although only a newer version was
deleted. There is no search for these markers, and lifecycle rules take them for real
ones and can permanently delete the version below, also after the upgrade. Keep the
rules disabled until this is done:

1. List the versions of objects that return 404 unexpectedly. The time of a wrong
   marker is when the deleted version was uploaded, not when it was deleted.
2. Compare the object with a replica, a backup or the records of the application.
3. If the marker is wrong, **heal the object first**, with `mc admin heal`. If a drive
   still has the record, this replaces the marker, and the content is removed from the
   tier later.
4. Only if it is still a delete marker then, delete it with its version ID. The older
   version can then be read again, but the server no longer removes the tiered content.

### State of replicated delete markers

Healing also keeps the replication state of a delete marker, and whether its removal
[waits to be replicated](#while-a-deletion-waits-to-be-replicated). Before, a healed
drive stored the marker without them. It could then be sent to the other site again. A
marker that waited for its removal counted as a real one, so that lifecycle rules could
delete the version below after drives were replaced. The same applied to drives that had
no version of the object when the marker was created.

- An older server still stores markers without their state on its own drives when they
  are healed. An upgraded server heals from any drive that has the state. If an older one
  does the healing, it can also send a marker without it to drives of upgraded servers.
- A drive that lost the state in this way isn't repaired by healing. If the removal of a
  marker is pending, the next attempt to replicate that stores it on all drives again. If
  no drive has it anymore, the marker stays, and has to be deleted with its version ID.
- If a request to delete a marker by its version ID fails because too few drives are
  available, healing can store that request on more drives. The marker is then removed
  after the replication, as if the request had been repeated.
- Times of the replication and the state of a resync can still be lost when a marker is
  moved to another pool, see
  [issue #282](https://github.com/relvo-labs/granary/issues/282). A marker can then be
  sent once more.

## Repeated signed headers are rejected

Since [issue #256](https://github.com/relvo-labs/granary/issues/256), signed
requests are rejected with HTTP 403 (`SignatureDoesNotMatch`) if a header is
repeated and the signature covers another value than the one that is used. This
applies to the `Authorization` header and to presigned URLs, even if the values
are equal:

- with Signature Version 2: more than one `Content-Type`;
- with Signature Version 2 and 4: more than one value of an `x-amz-*` header of
  which only the first one is used. These are the headers for the date, content
  hash, decoded length, session token, copy source with its range and
  conditions, metadata and tagging directives, Object Lock, replication status,
  server-side encryption, checksums and the archive options
  `x-amz-meta-minio-snowball-*`.

Headers that are used with all values can still be repeated, for example
`x-amz-meta-*` and, with Signature Version 4, `Content-Type`. Requests without a
signature are not affected. Common clients send each of these headers once; check
proxies that add headers if requests are rejected after an upgrade.

## Identity claims do not replace request conditions

Since [issue #241](https://github.com/relvo-labs/granary/issues/241), claims from
OpenID, LDAP or STS, and those of service accounts, are ignored in policy
conditions if they have the name of a condition that the server or the request
supplies. Examples are `prefix`, `delimiter`, `max-keys`, `signatureversion`,
`x-amz-server-side-encryption`, `object-lock-mode`, `principaltype` and `userid`.
This also applies to names with a namespace, such as `s3:prefix`, and to the
`conditions` sent to an external authorization plugin. The plugin still receives
all claims in `claims`.

If a policy uses `aws:userid` or `aws:PrincipalType` with the value of a claim
`userid` or `principaltype`, change it before upgrading: these keys now always
have the value described in the
[policy documentation](../multi-user/README.md#common-information-available-in-all-requests).
Claims still supply `jwt:*`, `ldap:*`, `aws:username` and `aws:groups` as before.
