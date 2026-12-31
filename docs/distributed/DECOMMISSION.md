# Decommissioning

Decommissiong is a mechanism in MinIO to drain older pools (usually with old hardware) and migrate the content from such pools to a newer pools (usually better hardware). Decommissioning spreads the data across all pools - for example, if you decommission `pool1`, all the data from `pool1` spreads across `pool2` and `pool3`.

> [!WARNING]
> **Granary: don't decommission a pool in production yet.** Decommissioning can permanently lose data that should be kept, and still report the pool as complete. See [Known data loss risks](#known-data-loss-risks) first.

## Features

- A pool in decommission still allows READ access to all its contents, newer WRITEs will automatically be scheduled to only pools not in decommission status.
- All versioned buckets maintain the same order for "versions" for each object after being decommissioned to the other pools.
- A pool interrupted during the decommission process, such as for a cluster restart, resumes from where it left off.

## Known data loss risks

This section applies to Granary, an unofficial fork derived from MinIO. The behavior comes from the code Granary is based on; it isn't new in Granary. There is no fix yet; progress is tracked in the issues below.

The content of the pool is removed as it is moved. After a loss, the drives of the old pool are not a backup.

| What can be lost | When | Issue |
|---|---|---|
| Versions that a normal lifecycle expiration would keep. They aren't copied, and are removed from the pool. This includes versions protected by Object Lock. | A lifecycle rule expires the current version, but would normally keep its data as a noncurrent version | [#204](https://github.com/relvo-labs/granary/issues/204) |
| The new content of an object that is uploaded again while the pool is being decommissioned. The older content can be moved over it, or an older delete marker can remove it. | Both the old version (or delete marker) and the new version are `null` versions, and the old one is moved to the pool that has the new one. Uploads create `null` versions if the bucket is unversioned, its versioning is suspended, or the object's prefix or folder is excluded from versioning | [#230](https://github.com/relvo-labs/granary/issues/230) |
| Objects below the name of another object, such as `a/b` next to `a`, that have not been moved yet when `a` is removed from the pool. This includes versions protected by Object Lock. | Both objects are in the same erasure set | [#209](https://github.com/relvo-labs/granary/issues/209) |
| All versions of an object in all pools, if the scanner checks it while only some versions have been moved. An older version or delete marker is then temporarily the latest one, and expires if it matches the rule and is old enough, although the complete object would not. The deletion is only queued at that time; it can run later and isn't checked again. | A rule uses `DelMarkerExpiration` (older delete marker) or `ExpiredObjectAllVersions` (older version that isn't on a remote tier). Such rules don't apply to buckets with Object Lock. Objects below its name can be deleted as well, also in other erasure sets. Plain `ExpiredObjectDeleteMarker` rules are not affected. | [#227](https://github.com/relvo-labs/granary/issues/227) |
| Objects whose version metadata can't be decoded. The final check skips them, so the pool can be reported as complete while they are still in it. | Damaged metadata, even if all drives are online | [#222](https://github.com/relvo-labs/granary/issues/222) |

#204, #209 and #230 were reproduced in local tests, except for the delete marker in #230. That case, #222 and #227 were found by reading the code.

`mc admin rebalance` moves objects in a similar way. The loss described in #209 was reproduced with it as well, and #230 applies to it according to the code.

Wait for the fix, and keep the pool. This also applies if a decommission is already running or complete: don't remove the pool from the configuration, and don't delete any backup. There is currently no reliable way to check that everything was moved:

- *Complete* status doesn't prove it.
- A successful read doesn't prove it. As long as the old pool is configured, objects are read from there too.
- A recursive listing can leave out `a/b` if `a` exists in the same erasure set. Copies and comparisons based on a listing, also to another deployment, miss the same objects.

## How to decommission a pool

> [!WARNING]
> Don't run this command in production until the [known problems](#known-data-loss-risks) are fixed. Data can already be lost while the pool is drained, even if you keep the pool. The rest of this guide describes how the feature is meant to work.

```
λ mc admin decommission start alias/ http://minio{1...2}/data{1...4}
```

## Status decommissioning a pool

### Decommissioning without args lists all pools

```
λ mc admin decommission status alias/
┌─────┬─────────────────────────────────┬──────────────────────────────────┬────────┐
│ ID  │ Pools                           │ Capacity                         │ Status │
│ 1st │ http://minio{1...2}/data{1...4} │ 439 GiB (used) / 561 GiB (total) │ Active │
│ 2nd │ http://minio{3...4}/data{1...4} │ 329 GiB (used) / 421 GiB (total) │ Active │
└─────┴─────────────────────────────────┴──────────────────────────────────┴────────┘
```

### Decommissioning status

```
λ mc admin decommission status alias/ http://minio{1...2}/data{1...4}
Decommissioning rate at 36 MiB/sec [4 TiB/50 TiB]
Started: 1 minute ago
```

Once it is **Complete**, the command prints the following. Don't remove the pool in Granary yet, see [Known data loss risks](#known-data-loss-risks).

```
λ mc admin decommission status alias/ http://minio{1...2}/data{1...4}
Decommission of pool http://minio{1...2}/data{1...4} is complete, you may now remove it from server command line
```

### A pool not under decommissioning will throw an error

```
λ mc admin decommission status alias/ http://minio{1...2}/data{1...4}
ERROR: This pool is not scheduled for decommissioning currently.
```

## Canceling a decommission

Stop an on-going decommission in progress, mainly used in situations when the load may be too high and you may want to schedule the decommission at a later point in time.

`mc admin decommission cancel` without an argument, lists out any on-going decommission in progress.

```
λ mc admin decommission cancel alias/
┌─────┬─────────────────────────────────┬──────────────────────────────────┬──────────┐
│ ID  │ Pools                           │ Capacity                         │ Status   │
│ 1st │ http://minio{1...2}/data{1...4} │ 439 GiB (used) / 561 GiB (total) │ Draining │
└─────┴─────────────────────────────────┴──────────────────────────────────┴──────────┘
```

> NOTE: Canceled decommission will not make the pool active again, since we might have  potentially partial namespace on the other pools, to avoid this scenario be absolutely sure to make decommissioning a planned well thought activity. This is not to be run on a daily basis.

```
λ mc admin decommission cancel alias/ http://minio{1...2}/data{1...4}
┌─────┬─────────────────────────────────┬──────────────────────────────────┬────────────────────┐
│ ID  │ Pools                           │ Capacity                         │ Status             │
│ 1st │ http://minio{1...2}/data{1...4} │ 439 GiB (used) / 561 GiB (total) │ Draining(Canceled) │
└─────┴─────────────────────────────────┴──────────────────────────────────┴────────────────────┘
```

If the decommission process fails for any reason, the status indicates failed.

```
λ mc admin decommission status alias/
┌─────┬─────────────────────────────────┬──────────────────────────────────┬──────────────────┐
│ ID  │ Pools                           │ Capacity                         │ Status           │
│ 1st │ http://minio{1...2}/data{1...4} │ 439 GiB (used) / 561 GiB (total) │ Draining(Failed) │
│ 2nd │ http://minio{3...4}/data{1...4} │ 329 GiB (used) / 421 GiB (total) │ Active           │
└─────┴─────────────────────────────────┴──────────────────────────────────┴──────────────────┘
```

## Restart a canceled or failed decommission

> [!WARNING]
> Restarting continues to remove content from the pool. Don't do this in production until the [known problems](#known-data-loss-risks) are fixed.

```
λ mc admin decommission start alias/ http://minio{1...2}/data{1...4}
```

## When decommission is 'Complete'

Once decommission is complete, it will be indicated with *Complete* status.  In Granary, don't remove the pool yet, even though the command says that you can; see [Known data loss risks](#known-data-loss-risks). The steps below only apply to a decommission that ran from start to end on a release that fixes these problems. If any part of it ran on an earlier release, keep the pool, even if it is shown as *Complete* after an upgrade: the status is stored and the pool isn't checked again. The steps remove the pool that is shown as *Complete*, the first one in this example; never remove an *Active* pool.

```
λ mc admin decommission status alias/
┌─────┬─────────────────────────────────┬──────────────────────────────────┬──────────┐
│ ID  │ Pools                           │ Capacity                         │ Status   │
│ 1st │ http://minio{1...2}/data{1...4} │ 439 GiB (used) / 561 GiB (total) │ Complete │
│ 2nd │ http://minio{3...4}/data{1...4} │ 329 GiB (used) / 421 GiB (total) │ Active   │
└─────┴─────────────────────────────────┴──────────────────────────────────┴──────────┘
```

- On baremetal setups, if you have `MINIO_VOLUMES="http://minio{1...2}/data{1...4} http://minio{3...4}/data{1...4}"`, you can remove the first argument `http://minio{1...2}/data{1...4}` to update your `MINIO_VOLUMES` setting, then restart all the servers in the setup in parallel using `systemctl restart minio`.

- On Kubernetes setups, the statefulset specification needs to be modified by changing the command line input for the MinIO container. Once the relevant changes are done, proceed to execute `kubectl apply -f statefulset.yaml`.

- On Operator based MinIO deployments, you need to modify the `tenant.yaml` specification and modify the `pools:` section from two entries to a single entry. After making relevant changes, proceed to execute `kubectl apply -f tenant.yaml`.

> Without a 'Complete' status any 'Active' or 'Draining' pool(s) are not allowed to be removed once configured.

## NOTE

- Empty delete markers (such as for objects with no other successor versions) do not transition to the new pool to avoid creating empty metadata on the other pool(s). If you believe transitioning empty delete markers is required, open a GitHub issue.

## TODO

- Richer progress UI is not present at the moment, this will be addressed in subsequent releases. Currently however a RATE of data transfer and usage increase is displayed via `mc`.
- Embedded Console UI does not support Decommissioning through the UI yet. This will be supported in future releases.
