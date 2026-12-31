# Decommissioning

Decommissiong is a mechanism in MinIO to drain older pools (usually with old hardware) and migrate the content from such pools to a newer pools (usually better hardware). Decommissioning spreads the data across all pools - for example, if you decommission `pool1`, all the data from `pool1` spreads across `pool2` and `pool3`.

> [!WARNING]
> **Granary: don't decommission a pool in production yet.** Decommissioning can permanently lose data that should be kept, and still report the pool as complete. See [Known data loss risks](#known-data-loss-risks) first.

## Features

- A pool in decommission still allows READ access to all its contents, newer WRITEs will automatically be scheduled to only pools not in decommission status.
- All versioned buckets maintain the same order for "versions" for each object after being decommissioned to the other pools.
- A pool interrupted during the decommission process, such as for a cluster restart, resumes from where it left off.

## Known data loss risks

This section applies to Granary, an unofficial fork derived from MinIO. The behavior comes from the code Granary is based on; it isn't new in Granary. A fix is in progress in [issue #204](https://github.com/relvo-labs/granary/issues/204).

The content of the pool is removed as it is moved. After a loss, the drives of the old pool are not a backup.

| What can be lost | When | Issue |
|---|---|---|
| Versions that a lifecycle rule considers expired but that should be kept, including versions protected by Object Lock. For example, expiring the current version in a versioned bucket should only add a delete marker, but the version isn't copied and is removed with the pool. | The bucket has lifecycle expiration rules | [#204](https://github.com/relvo-labs/granary/issues/204) |
| An object uploaded while the pool is being decommissioned. The older content can be moved over it. | The bucket is unversioned, or its versioning is suspended | [#230](https://github.com/relvo-labs/granary/issues/230) |
| Objects below the name of another object, such as `a/b` next to `a`, that have not been moved yet when `a` is removed from the pool | Both names exist in the same erasure set | [#209](https://github.com/relvo-labs/granary/issues/209) |
| The versions of an object that have not been moved yet, if the scanner sees an older delete marker as the latest version and expires the whole object | The bucket has rules that expire delete markers or all versions, and no Object Lock | [#227](https://github.com/relvo-labs/granary/issues/227) |
| Objects with unreadable metadata. The final check skips them, so the pool can be reported as complete. | Drives are damaged or missing | [#222](https://github.com/relvo-labs/granary/issues/222) |

#204, #209 and #230 were reproduced in local tests. #222 and #227 were found by reading the code.

`mc admin rebalance` moves objects in a similar way. #209 applies to it as well, and so does #230 according to the code.

If you can't wait for the fix:

1. Make an independent copy of the data on another deployment, and check that it can be read. Include all versions you need.
2. Heal the pool first, and don't start while drives are offline or damaged.
3. Remove or disable the lifecycle expiration rules of all buckets. Only enable them again after the pool is complete.
4. Stop all writes, at least to buckets without versioning or with suspended versioning.
5. Record a recursive listing with all versions before you start, for example with `mc ls --recursive --versions`, and compare it when the pool is complete. Keep the independent copy until then.

These steps lower the risk. They don't prevent the loss of objects below the name of another object; only the independent copy helps with that.

## How to decommission a pool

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

Once it is **Complete**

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

```
λ mc admin decommission start alias/ http://minio{1...2}/data{1...4}
```

## When decommission is 'Complete'

Once decommission is complete, it will be indicated with *Complete* status.  *Complete* means that now you can now safely remove the first pool argument from the MinIO command line.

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
- Transitioned Hot Tier's as pooled setups are not currently supported, attempting to decommission buckets with ILM Transition will be rejected by the server. This will be supported in future releases.
- Embedded Console UI does not support Decommissioning through the UI yet. This will be supported in future releases.
