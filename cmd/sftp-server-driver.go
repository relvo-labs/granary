// Copyright (c) 2015-2024 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/pkg/v3/mimedb"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	// Maximum lookahead and reorder buffer budget per file.
	ftpMaxWriteOffset = 100 << 20
	// The shared budget covers all uploads across channels on one SSH connection.
	sftpConnectionBufferLimit = 128 << 20
	// Charge small segments as full blocks to bound the number of queue entries.
	sftpMinBufferCharge = 32 << 10

	// The SDK allocates one buffer of this size for each upload of unknown
	// length. Without an explicit size it uses 528 MiB to support 5 TiB objects.
	sftpUploadPartSize = 64 << 20
	// Largest upload that fits in the 10000 parts allowed by S3, 625 GiB.
	sftpMaxUploadSize = sftpUploadPartSize * globalMaxPartID
)

var (
	errSFTPWriteBufferFull = errors.New("SFTP upload reorder buffer is full")
	errSFTPUploadTooLarge  = errors.New("SFTP upload exceeds the maximum file size of 625 GiB")
)

type sftpWriteBudget struct {
	mu    sync.Mutex
	limit int
	used  int
}

func (b *sftpWriteBudget) reserve(size int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if size > b.limit-b.used {
		return false
	}
	b.used += size
	return true
}

func (b *sftpWriteBudget) release(size int) {
	b.mu.Lock()
	b.used -= size
	b.mu.Unlock()
}

type sftpDriver struct {
	permissions *ssh.Permissions
	endpoint    string
	remoteIP    string
	uploadCtx   context.Context
	writeBudget *sftpWriteBudget
}

//msgp:ignore sftpMetrics
type sftpMetrics struct{}

var globalSftpMetrics sftpMetrics

func sftpTrace(s *sftp.Request, startTime time.Time, source string, user string, err error, sz int64) madmin.TraceInfo {
	var errStr string
	if err != nil {
		errStr = err.Error()
	}
	return madmin.TraceInfo{
		TraceType: madmin.TraceFTP,
		Time:      startTime,
		NodeName:  globalLocalNodeName,
		FuncName:  s.Method,
		Duration:  time.Since(startTime),
		Path:      s.Filepath,
		Error:     errStr,
		Bytes:     sz,
		Custom: map[string]string{
			"user":   user,
			"cmd":    s.Method,
			"param":  s.Filepath,
			"source": source,
		},
	}
}

func (m *sftpMetrics) log(s *sftp.Request, user string) func(sz int64, err error) {
	startTime := time.Now()
	source := getSource(2)
	return func(sz int64, err error) {
		globalTrace.Publish(sftpTrace(s, startTime, source, user, err, sz))
	}
}

// NewSFTPDriver initializes sftp.Handlers implementation of following interfaces
//
// - sftp.Fileread
// - sftp.Filewrite
// - sftp.Filelist
// - sftp.Filecmd
func NewSFTPDriver(ctx context.Context, perms *ssh.Permissions, remoteIP string, budget *sftpWriteBudget) sftp.Handlers {
	handler := &sftpDriver{
		endpoint:    fmt.Sprintf("127.0.0.1:%s", globalMinioPort),
		permissions: perms,
		remoteIP:    remoteIP,
		uploadCtx:   ctx,
		writeBudget: budget,
	}
	return sftp.Handlers{
		FileGet:  handler,
		FilePut:  handler,
		FileCmd:  handler,
		FileList: handler,
	}
}

type forwardForTransport struct {
	tr  http.RoundTripper
	fwd string
}

func (f forwardForTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("X-Forwarded-For", f.fwd)
	return f.tr.RoundTrip(r)
}

func (f *sftpDriver) getMinIOClient() (*minio.Client, error) {
	return f.newMinIOClient(globalRemoteFTPClientTransport)
}

func (f *sftpDriver) newMinIOClient(tr http.RoundTripper) (*minio.Client, error) {
	mcreds := credentials.NewStaticV4(
		f.permissions.CriticalOptions["AccessKey"],
		f.permissions.CriticalOptions["SecretKey"],
		f.permissions.CriticalOptions["SessionToken"],
	)
	// Set X-Forwarded-For on all requests.
	if f.remoteIP != "" {
		tr = forwardForTransport{tr: tr, fwd: f.remoteIP}
	}
	return minio.New(f.endpoint, &minio.Options{
		TrailingHeaders: true,
		Creds:           mcreds,
		Secure:          globalIsTLS,
		Transport:       tr,
	})
}

func (f *sftpDriver) AccessKey() string {
	return f.permissions.CriticalOptions["AccessKey"]
}

func (f *sftpDriver) Fileread(r *sftp.Request) (ra io.ReaderAt, err error) {
	// This is not timing the actual read operation, but the time it takes to prepare the reader.
	stopFn := globalSftpMetrics.log(r, f.AccessKey())
	defer stopFn(0, err)

	flags := r.Pflags()
	if !flags.Read {
		// sanity check
		return nil, os.ErrInvalid
	}

	bucket, object := path2BucketObject(r.Filepath)
	if bucket == "" {
		return nil, errors.New("bucket name cannot be empty")
	}

	clnt, err := f.getMinIOClient()
	if err != nil {
		return nil, err
	}

	obj, err := clnt.GetObject(context.Background(), bucket, object, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}

	_, err = obj.Stat()
	if err != nil {
		return nil, err
	}

	return obj, nil
}

type sftpWriteSegment struct {
	offset int64
	data   []byte
}

type writerAt struct {
	w          *io.PipeWriter
	done       chan struct{}
	budget     *sftpWriteBudget
	fileLimit  int
	terminalMu sync.Mutex
	failure    error

	mu         sync.Mutex
	closed     bool
	nextOffset int64
	queued     int
	buffer     []sftpWriteSegment
}

func startSFTPWrite(ctx context.Context, budget *sftpWriteBudget, fileLimit int, upload func(io.Reader) error) *writerAt {
	r, w := io.Pipe()
	writer := &writerAt{w: w, done: make(chan struct{}), budget: budget, fileLimit: fileLimit}
	stop := context.AfterFunc(ctx, func() { writer.TransferError(ctx.Err()) })
	go func() {
		defer close(writer.done)
		defer r.Close()
		defer stop()
		if err := upload(r); err != nil {
			writer.TransferError(err)
		}
	}()
	return writer
}

func (w *writerAt) fail(err error) {
	w.terminalMu.Lock()
	defer w.terminalMu.Unlock()
	if w.failure == nil {
		w.failure = err
		// The multipart uploader treats EOF and unexpected EOF as a final part.
		// Wrap transfer errors so an interrupted stream cannot finalize that way.
		_ = w.w.CloseWithError(fmt.Errorf("SFTP upload failed: %w", err))
	}
}

func (w *writerAt) transferFailure() error {
	w.terminalMu.Lock()
	defer w.terminalMu.Unlock()
	return w.failure
}

func (w *writerAt) discardBuffer() {
	w.buffer = nil
	w.budget.release(w.queued)
	w.queued = 0
}

// TransferError can run while WriteAt is blocked in the pipe.
func (w *writerAt) TransferError(err error) {
	w.fail(err)
	w.mu.Lock()
	w.discardBuffer()
	w.mu.Unlock()
}

func (w *writerAt) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		if len(w.buffer) != 0 {
			w.fail(errors.New("SFTP upload ended with missing file segments"))
			w.discardBuffer()
		} else {
			w.terminalMu.Lock()
			_ = w.w.Close()
			w.terminalMu.Unlock()
		}
	}
	w.mu.Unlock()

	<-w.done
	return w.transferFailure()
}

func (w *writerAt) WriteAt(b []byte, offset int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := w.transferFailure(); err != nil {
		return 0, err
	}
	if w.closed {
		return 0, os.ErrClosed
	}

	err := w.writeAt(b, offset)
	if err != nil {
		w.fail(err)
		w.discardBuffer()
		return 0, w.transferFailure()
	}
	if err := w.transferFailure(); err != nil {
		w.discardBuffer()
		return 0, err
	}
	return len(b), nil
}

// writeAt requires w.mu. The queue is ordered by offset and contains only
// disjoint segments, so overlap can be checked using the neighboring entries.
func (w *writerAt) writeAt(b []byte, offset int64) error {
	if offset < w.nextOffset || offset-w.nextOffset > ftpMaxWriteOffset || offset > math.MaxInt64-int64(len(b)) {
		return fmt.Errorf("invalid SFTP write offset %d (next offset %d)", offset, w.nextOffset)
	}
	if len(b) == 0 {
		return nil
	}
	i, duplicate := slices.BinarySearchFunc(w.buffer, offset, func(segment sftpWriteSegment, offset int64) int {
		return cmp.Compare(segment.offset, offset)
	})
	if duplicate ||
		(i > 0 && offset-w.buffer[i-1].offset < int64(len(w.buffer[i-1].data))) ||
		(i < len(w.buffer) && w.buffer[i].offset-offset < int64(len(b))) {
		return fmt.Errorf("SFTP write overlaps a queued segment at offset %d", offset)
	}

	if offset != w.nextOffset {
		charge := max(len(b), sftpMinBufferCharge)
		if charge > w.fileLimit-w.queued || !w.budget.reserve(charge) {
			return errSFTPWriteBufferFull
		}
		w.queued += charge
		w.buffer = slices.Insert(w.buffer, i, sftpWriteSegment{offset: offset, data: bytes.Clone(b)})
		return nil
	}

	if _, err := w.w.Write(b); err != nil {
		return err
	}
	w.nextOffset += int64(len(b))
	for len(w.buffer) > 0 && w.buffer[0].offset == w.nextOffset {
		segment := w.buffer[0]
		if _, err := w.w.Write(segment.data); err != nil {
			return err
		}
		w.nextOffset += int64(len(segment.data))
		w.buffer[0] = sftpWriteSegment{}
		w.buffer = w.buffer[1:]
		charge := max(len(segment.data), sftpMinBufferCharge)
		w.queued -= charge
		w.budget.release(charge)
	}
	if len(w.buffer) == 0 {
		w.buffer = nil
	}
	return nil
}

// sftpUploadLimitReader fails uploads larger than remaining bytes. After its
// last part the SDK completes the upload without reading further, which would
// leave a truncated object. The bytes that reach the limit are therefore
// returned only once the end of the upload is confirmed.
type sftpUploadLimitReader struct {
	r         io.Reader
	remaining int64
	err       error
}

func (l *sftpUploadLimitReader) Read(b []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	if len(b) == 0 {
		return 0, nil
	}
	n, err := l.r.Read(b[:min(int64(len(b)), l.remaining)])
	l.remaining -= int64(n)
	if err == nil && l.remaining == 0 {
		if _, err = io.ReadFull(l.r, make([]byte, 1)); err == nil {
			err = errSFTPUploadTooLarge
		}
	}
	if err == io.ErrUnexpectedEOF {
		// The SDK treats this error as the end of the upload.
		err = fmt.Errorf("SFTP upload source failed: %w", err)
	}
	l.err = err
	if err != nil && err != io.EOF {
		// The SDK ignores an error returned with enough bytes to fill a part.
		return 0, err
	}
	return n, err
}

const (
	sftpMultipartCleanupTimeout = 30 * time.Second
	// Deadline of the S3 abort request, separate from the object layer cleanup.
	sftpMultipartAbortTimeout = 10 * time.Second
)

// sftpMultipartTransport records the upload ID returned to this handle. The
// SDK aborts with the upload context, which may be canceled, and ignores
// errors, so the driver needs the ID to clean up independently.
type sftpMultipartTransport struct {
	http.RoundTripper
	uploadID string
}

func (t *sftpMultipartTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || !r.URL.Query().Has("uploads") {
		return t.RoundTripper.RoundTrip(r)
	}
	if err := r.Context().Err(); err != nil {
		return nil, err
	}

	// If a disconnect races with initiation, give the backend a bounded
	// interval to return the ID needed for cleanup.
	ctx, finish := context.WithCancel(context.WithoutCancel(r.Context()))
	defer finish()
	stop := context.AfterFunc(r.Context(), func() {
		timer := time.NewTimer(sftpMultipartCleanupTimeout)
		defer timer.Stop()
		select {
		case <-timer.C:
			finish()
		case <-ctx.Done():
		}
	})
	defer stop()

	resp, err := t.RoundTripper.RoundTrip(r.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const maxInitiateResponse = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxInitiateResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxInitiateResponse {
		return nil, errors.New("S3 multipart initiation response exceeds 64 KiB")
	}
	if resp.StatusCode == http.StatusOK {
		var result struct {
			UploadID string `xml:"UploadId"`
		}
		if xml.NewDecoder(bytes.NewReader(body)).Decode(&result) == nil {
			t.uploadID = result.UploadID
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// abortMultipartUpload tries to remove the upload that the server created for
// a failed SFTP upload. The account may be allowed to upload but not to abort,
// so the object layer is used if the S3 request fails. Bucket federation can
// forward S3 requests to another cluster, so only the S3 request is used then.
// The periodic cleanup of stale uploads handles anything left behind.
func (f *sftpDriver) abortMultipartUpload(clnt *minio.Client, bucket, object, uploadID string, s3Timeout time.Duration) error {
	ctx := context.WithoutCancel(f.uploadCtx)
	s3Ctx, s3Cancel := context.WithTimeout(ctx, s3Timeout)
	defer s3Cancel()
	core := minio.Core{Client: clnt}
	err := core.AbortMultipartUpload(s3Ctx, bucket, object, uploadID)
	if err == nil || minio.ToErrorResponse(err).Code == "NoSuchUpload" {
		return nil
	}
	objAPI := newObjectLayerFn()
	if objAPI == nil || globalDNSConfig != nil {
		return err
	}
	localCtx, localCancel := context.WithTimeout(ctx, sftpMultipartCleanupTimeout)
	defer localCancel()
	localErr := objAPI.AbortMultipartUpload(localCtx, bucket, object, uploadID, ObjectOptions{NoAuditLog: true})
	if _, ok := localErr.(InvalidUploadID); ok || localErr == nil {
		return nil
	}
	return errors.Join(err, localErr)
}

func (f *sftpDriver) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return f.filewrite(r, sftpUploadPartSize, sftpMaxUploadSize)
}

func (f *sftpDriver) filewrite(r *sftp.Request, partSize uint64, maxSize int64) (w io.WriterAt, err error) {
	stopFn := globalSftpMetrics.log(r, f.AccessKey())
	defer func() {
		if err != nil {
			// If there is an error, we never started the goroutine.
			stopFn(0, err)
		}
	}()

	flags := r.Pflags()
	if !flags.Write {
		// sanity check
		return nil, os.ErrInvalid
	}

	bucket, object := path2BucketObject(r.Filepath)
	if bucket == "" {
		return nil, errors.New("bucket name cannot be empty")
	}

	multipart := &sftpMultipartTransport{RoundTripper: globalRemoteFTPClientTransport}
	clnt, err := f.newMinIOClient(multipart)
	if err != nil {
		return nil, err
	}
	ok, err := clnt.BucketExists(f.uploadCtx, bucket)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, os.ErrNotExist
	}

	return startSFTPWrite(f.uploadCtx, f.writeBudget, ftpMaxWriteOffset, func(r io.Reader) error {
		r = &sftpUploadLimitReader{r: r, remaining: maxSize}
		oi, err := clnt.PutObject(f.uploadCtx, bucket, object, r, -1, minio.PutObjectOptions{
			PartSize:             partSize,
			ContentType:          mimedb.TypeByExtension(path.Ext(object)),
			DisableContentSha256: true,
			Checksum:             minio.ChecksumFullObjectCRC32C,
		})
		if err != nil && multipart.uploadID != "" {
			if abortErr := f.abortMultipartUpload(clnt, bucket, object, multipart.uploadID, sftpMultipartAbortTimeout); abortErr != nil {
				err = errors.Join(err, fmt.Errorf("abort SFTP multipart upload: %w", abortErr))
			}
		}
		stopFn(oi.Size, err)
		return err
	}), nil
}

func (f *sftpDriver) Filecmd(r *sftp.Request) (err error) {
	stopFn := globalSftpMetrics.log(r, f.AccessKey())
	defer func() { stopFn(0, err) }()

	clnt, err := f.getMinIOClient()
	if err != nil {
		return err
	}

	switch r.Method {
	case "Setstat", "Rename", "Link", "Symlink":
		return sftp.ErrSSHFxOpUnsupported

	case "Rmdir":
		bucket, prefix := path2BucketObject(r.Filepath)
		if bucket == "" {
			return errors.New("deleting all buckets not allowed")
		}

		return removeFTPDirectory(r.Context(), clnt, bucket, prefix)

	case "Remove":
		bucket, object := path2BucketObject(r.Filepath)
		if bucket == "" {
			return errors.New("bucket name cannot be empty")
		}

		return clnt.RemoveObject(context.Background(), bucket, object, minio.RemoveObjectOptions{})

	case "Mkdir":
		bucket, prefix := path2BucketObject(r.Filepath)
		if bucket == "" {
			return errors.New("bucket name cannot be empty")
		}

		if prefix == "" {
			return clnt.MakeBucket(context.Background(), bucket, minio.MakeBucketOptions{Region: globalSite.Region()})
		}

		dirPath := buildMinioDir(prefix)

		_, err = clnt.PutObject(context.Background(), bucket, dirPath, bytes.NewReader([]byte("")), 0,
			minio.PutObjectOptions{DisableContentSha256: true},
		)
		return err
	}

	return NotImplemented{}
}

type listerAt []os.FileInfo

// Modeled after strings.Reader's ReadAt() implementation
func (f listerAt) ListAt(ls []os.FileInfo, offset int64) (int, error) {
	var n int
	if offset >= int64(len(f)) {
		return 0, io.EOF
	}
	n = copy(ls, f[offset:])
	if n < len(ls) {
		return n, io.EOF
	}
	return n, nil
}

func (f *sftpDriver) Filelist(r *sftp.Request) (la sftp.ListerAt, err error) {
	stopFn := globalSftpMetrics.log(r, f.AccessKey())
	defer stopFn(0, err)

	clnt, err := f.getMinIOClient()
	if err != nil {
		return nil, err
	}

	switch r.Method {
	case "List":
		var files []os.FileInfo

		bucket, prefix := path2BucketObject(r.Filepath)
		if bucket == "" {
			buckets, err := clnt.ListBuckets(r.Context())
			if err != nil {
				return nil, err
			}

			for _, bucket := range buckets {
				files = append(files, &minioFileInfo{
					p:     bucket.Name,
					info:  minio.ObjectInfo{Key: bucket.Name, LastModified: bucket.CreationDate},
					isDir: true,
				})
			}

			return listerAt(files), nil
		}

		prefix = retainSlash(prefix)

		for object := range clnt.ListObjects(r.Context(), bucket, minio.ListObjectsOptions{
			Prefix:    prefix,
			Recursive: false,
		}) {
			if object.Err != nil {
				return nil, object.Err
			}

			if object.Key == prefix {
				continue
			}

			isDir := strings.HasSuffix(object.Key, SlashSeparator)
			files = append(files, &minioFileInfo{
				p:     pathClean(strings.TrimPrefix(object.Key, prefix)),
				info:  object,
				isDir: isDir,
			})
		}

		return listerAt(files), nil

	case "Stat":
		if r.Filepath == SlashSeparator {
			return listerAt{&minioFileInfo{
				p:     r.Filepath,
				isDir: true,
			}}, nil
		}

		bucket, object := path2BucketObject(r.Filepath)
		if bucket == "" {
			return nil, errors.New("bucket name cannot be empty")
		}

		if object == "" {
			ok, err := clnt.BucketExists(context.Background(), bucket)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, os.ErrNotExist
			}
			return listerAt{&minioFileInfo{
				p:     pathClean(bucket),
				info:  minio.ObjectInfo{Key: bucket},
				isDir: true,
			}}, nil
		}

		objInfo, err := clnt.StatObject(context.Background(), bucket, object, minio.StatObjectOptions{})
		if err != nil {
			if minio.ToErrorResponse(err).Code == "NoSuchKey" {
				// dummy return to satisfy LIST (stat -> list) behavior.
				return listerAt{&minioFileInfo{
					p:     pathClean(object),
					info:  minio.ObjectInfo{Key: object},
					isDir: true,
				}}, nil
			}
			return nil, err
		}

		isDir := strings.HasSuffix(objInfo.Key, SlashSeparator)
		return listerAt{&minioFileInfo{
			p:     pathClean(object),
			info:  objInfo,
			isDir: isDir,
		}}, nil
	}

	return nil, NotImplemented{}
}
