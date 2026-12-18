// Package s3 wraps the AWS SDK Go v2 S3 client for Nightjar's
// S3-compatible object storage (AWS S3 in production, Silo/MinIO
// locally). T1.4 adds the path-style client the raw archiver uses to
// write immutable archive objects.
package s3
