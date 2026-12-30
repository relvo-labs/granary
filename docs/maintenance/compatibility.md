# Compatibility exceptions

Granary is an unofficial fork derived from MinIO. The following exceptions
apply to inherited S3 behavior.

## Proxy-injected SigV4 headers

Since issue #25, SigV4
requests carrying unsigned `x-amz-*` headers, such as CloudFront's injected
`X-Amz-Cf-Id`, are rejected with HTTP 400. Such deployments must strip the
header at the proxy or use a configuration that does not inject it. This
behavior is not relaxed by an allowlist.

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
