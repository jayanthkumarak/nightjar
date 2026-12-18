// Package kafka wraps franz-go for the ingest gateway and the
// normalizer. The T1.2 producer API (Envelope, Message, Producer,
// FranzProducer) is the single definition both sides use; T1.3 adds
// the consumer and its topic constants beside them.
package kafka
