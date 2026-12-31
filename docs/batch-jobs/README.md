# MinIO Batch Job
MinIO Batch jobs is an MinIO object management feature that lets you manage objects at scale. Jobs currently supported by MinIO

- Replicate objects between buckets on multiple sites
- Expire objects and object versions of a bucket

Upcoming Jobs

- Copy objects from NAS to MinIO
- Copy objects from HDFS to MinIO

## Replication Job
To perform replication via batch jobs, you create a job. The job consists of a job description YAML that describes

- Source location from where the objects must be copied from
- Target location from where the objects must be copied to
- Fine grained filtering is available to pick relevant objects from source to copy from

MinIO batch jobs framework also provides

- Retrying a failed job automatically driven by user input
- Monitoring job progress in real-time
- Send notifications upon completion or failure to user configured target

Following YAML describes the structure of a replication job, each value is documented and self-describing.

```yaml
replicate:
  apiVersion: v1
  # source of the objects to be replicated
  source:
	type: TYPE # valid values are "minio"
	bucket: BUCKET
	prefix: PREFIX
	# NOTE: if source is remote then target must be "local"
	# endpoint: ENDPOINT
	# credentials:
	#   accessKey: ACCESS-KEY
	#   secretKey: SECRET-KEY
	#   sessionToken: SESSION-TOKEN # Available when rotating credentials are used

  # target where the objects must be replicated
  target:
	type: TYPE # valid values are "minio"
	bucket: BUCKET
	prefix: PREFIX
	# NOTE: if target is remote then source must be "local"
	# endpoint: ENDPOINT
	# credentials:
	#   accessKey: ACCESS-KEY
	#   secretKey: SECRET-KEY
	#   sessionToken: SESSION-TOKEN # Available when rotating credentials are used

  # optional flags based filtering criteria
  # for all source objects
  flags:
	filter:
	  newerThan: "7d" # match objects newer than this value (e.g. 7d10h31s)
	  olderThan: "7d" # match objects older than this value (e.g. 7d10h31s)
	  createdAfter: "date" # match objects created after "date"
	  createdBefore: "date" # match objects created before "date"

	  ## NOTE: tags are not supported when "source" is remote.
	  # tags:
	  #   - key: "name"
	  #     value: "pick*" # match objects with tag 'name', with all values starting with 'pick'

	  ## NOTE: metadata filter not supported when "source" is non MinIO.
	  # metadata:
	  #   - key: "content-type"
	  #     value: "image/*" # match objects with 'content-type', with all values starting with 'image/'

	notify:
	  endpoint: "https://notify.endpoint" # notification endpoint to receive job status events
	  token: "Bearer xxxxx" # optional authentication token for the notification endpoint

	retry:
	  attempts: 10 # number of retries for the job before giving up
	  delay: "500ms" # least amount of delay between each retry
```

You can create and run multiple 'replication' jobs at a time there are no predefined limits set.

## Expiration Job
An expiration job deletes the objects of a bucket that match its rules. For each matching object, `purge.retainVersions` is the number of latest versions to keep; the default `0` deletes all of them. Run `mc batch generate alias/ expire` for a commented job description.

### Buckets with Object Lock
A job never deletes a version that is under `COMPLIANCE` or `GOVERNANCE` retention, or under legal hold, at the time of its deletion. There is no option to bypass governance retention. The job skips such versions, expires all others, and still completes.

- More versions than `retainVersions` can remain. Protected versions are not taken into account when choosing which latest versions to retain.
- Delete markers and unprotected versions newer than a protected version are deleted as usual. The protected version then becomes the current version of the object, so an object hidden by a delete marker becomes visible again.
- To expire the versions that were skipped, start a job again after the retention has ended or the legal hold has been removed. The object must still match a rule then, and rules look at the latest version. A job that only has rules of `type: deleted` no longer selects an object once its delete marker is gone, because the version left behind is now the latest one. Use a rule of `type: object` that matches it instead.
- A version also counts as protected if only the copy on one drive says so, for example because the drive was offline when a legal hold was removed. If such a version is still skipped, remove the legal hold again while all drives are online.
- If the Object Lock configuration of the bucket or the lock settings of a version cannot be read, the version is not deleted. It is retried and then reported as failed. The same applies if the lock settings on any drive are incomplete or invalid, for example a retention mode without a date, or if the server set in `MINIO_NTP_SERVER` does not answer and the version has a retention.
- A version whose deletion is still being replicated is also kept while it is protected.
- With `retainVersions: 0`, the latest version of an object is deleted after all others. It is kept and reported as failed if another version of the object could not be deleted. Waiting for the others does not count towards its `retry` attempts, so an object can take up to twice as many rounds.

The result sent to the `notify` endpoint reports each outcome separately:

| Field | Object versions |
| :-- | :-- |
| `objects` | deleted, without delete markers |
| `objectsProtected` | skipped because of retention or legal hold |
| `objectsFailed` | not deleted because of an error |

If versions were skipped, the server also logs their number when the job ends. `mc batch status` does not show it. `mc admin trace --call batch-expiration` shows each skipped version with the error `Object is WORM protected and cannot be overwritten`.

## Batch Jobs Terminology

### Job
A job is the basic unit of work for MinIO Batch Job. A job is a self describing YAML, once this YAML is submitted and evaluated - MinIO performs the requested actions on each of the objects obtained under the described criteria in job YAML file.

### Type
Type describes the job type, such as replicating objects between MinIO sites. Each job performs a single type of operation across all objects that match the job description criteria.

## Batch Jobs via Commandline
[mc](http://github.com/minio/mc) provides 'mc batch' command to create, start and manage submitted jobs.

```
NAME:
  mc batch - manage batch jobs

USAGE:
  mc batch COMMAND [COMMAND FLAGS | -h] [ARGUMENTS...]

COMMANDS:
  generate  generate a new batch job definition
  start     start a new batch job
  list, ls  list all current batch jobs
  status    summarize job events on MinIO server in real-time
  describe  describe job definition for a job
```

### Generate a job yaml
```
mc batch generate alias/ replicate
```

### Start the batch job (returns back the JID)
```
mc batch start alias/ ./replicate.yaml
Successfully start 'replicate' job `E24HH4nNMcgY5taynaPfxu` on '2022-09-26 17:19:06.296974771 -0700 PDT'
```

### List all batch jobs
```
mc batch list alias/
ID                      TYPE            USER            STARTED
E24HH4nNMcgY5taynaPfxu  replicate       minioadmin      1 minute ago
```

### List all 'replicate' batch jobs
```
mc batch list alias/ --type replicate
ID                      TYPE            USER            STARTED
E24HH4nNMcgY5taynaPfxu  replicate       minioadmin      1 minute ago
```

### Real-time 'status' for a batch job
```
mc batch status myminio/ E24HH4nNMcgY5taynaPfxu
●∙∙
Objects:        28766
Versions:       28766
Throughput:     3.0 MiB/s
Transferred:    406 MiB
Elapsed:        2m14.227222868s
CurrObjName:    share/doc/xml-core/examples/foo.xmlcatalogs
```

### 'describe' the batch job yaml.
```
mc batch describe myminio/ E24HH4nNMcgY5taynaPfxu
replicate:
  apiVersion: v1
...
```
