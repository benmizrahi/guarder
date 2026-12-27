// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/bigquery"
	"cloud.google.com/go/pubsub"
	"github.com/benmizrahi/guarder/pkg/logger"
	"google.golang.org/api/iterator"
)

// AuditEvent represents a single request evaluation event persisted to Pub/Sub and BigQuery.
type AuditEvent struct {
	Timestamp     time.Time `json:"timestamp" bigquery:"timestamp"`
	Method        string    `json:"method" bigquery:"method"`
	URI           string    `json:"uri" bigquery:"uri"`
	ContextType   string    `json:"context_type" bigquery:"context_type"`
	Content       string    `json:"content" bigquery:"content"`
	Verdict       string    `json:"verdict" bigquery:"verdict"`
	Confidence    float64   `json:"confidence" bigquery:"confidence"`
	ActionTaken   string    `json:"action_taken" bigquery:"action_taken"`
	Reason        string    `json:"reason" bigquery:"reason"`
	LatencyMs     float64   `json:"latency_ms" bigquery:"latency_ms"`
	ActivePresets string    `json:"active_presets" bigquery:"active_presets"`
	ModelName     string    `json:"model_name" bigquery:"model_name"`
	InstanceID    string    `json:"instance_id" bigquery:"instance_id"`
}

// Exporter manages asynchronous streaming of audit telemetry to Google Cloud Pub/Sub and BigQuery.
type Exporter struct {
	projectID     string
	pubsubTopicID string
	bqDatasetID   string
	bqTableID     string
	instanceID    string

	pubsubClient *pubsub.Client
	pubsubTopic  *pubsub.Topic
	bqClient     *bigquery.Client
	bqInserter   *bigquery.Inserter

	eventQueue chan AuditEvent
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	enabled    bool
}

// Config contains parameters for configuring the telemetry exporter.
type Config struct {
	ProjectID     string
	PubsubTopicID string
	BQDatasetID   string
	BQTableID     string
	QueueSize     int
}

// NewExporterFromEnv initializes the exporter using standard GCP environment variables.
func NewExporterFromEnv() *Exporter {
	projectID := os.Getenv("GCP_PROJECT_ID")
	if projectID == "" {
		projectID = os.Getenv("GOOGLE_CLOUD_PROJECT")
	}

	pubsubTopic := os.Getenv("PUBSUB_TOPIC_ID")
	if pubsubTopic == "" {
		pubsubTopic = os.Getenv("PUBSUB_TOPIC")
	}

	bqDataset := os.Getenv("BIGQUERY_DATASET")
	bqTable := os.Getenv("BIGQUERY_TABLE")
	if bqTable == "" && bqDataset != "" {
		bqTable = "audit_logs"
	}

	return NewExporter(Config{
		ProjectID:     projectID,
		PubsubTopicID: pubsubTopic,
		BQDatasetID:   bqDataset,
		BQTableID:     bqTable,
		QueueSize:     10000,
	})
}

// NewExporter creates and starts a new telemetry exporter with background async workers.
func NewExporter(cfg Config) *Exporter {
	ctx, cancel := context.WithCancel(context.Background())
	queueSize := cfg.QueueSize
	if queueSize <= 0 {
		queueSize = 5000
	}

	instanceID := os.Getenv("HOSTNAME")
	if instanceID == "" {
		instanceID = "guarder-local"
	}

	exp := &Exporter{
		projectID:     cfg.ProjectID,
		pubsubTopicID: cfg.PubsubTopicID,
		bqDatasetID:   cfg.BQDatasetID,
		bqTableID:     cfg.BQTableID,
		instanceID:    instanceID,
		eventQueue:    make(chan AuditEvent, queueSize),
		ctx:           ctx,
		cancel:        cancel,
	}

	// If no project ID or targets configured, run in disabled/local mode
	if cfg.ProjectID == "" && cfg.PubsubTopicID == "" && cfg.BQDatasetID == "" {
		logger.Info("TelemetryExporter: Running in local mode (GCP Pub/Sub & BigQuery export disabled)")
		return exp
	}

	// 1. Initialize Pub/Sub Client if configured
	if cfg.ProjectID != "" && cfg.PubsubTopicID != "" {
		cleanTopic := cfg.PubsubTopicID
		if idx := strings.LastIndex(cleanTopic, "/"); idx != -1 {
			cleanTopic = cleanTopic[idx+1:]
		}
		psClient, err := pubsub.NewClient(ctx, cfg.ProjectID)
		if err != nil {
			logger.Warn("TelemetryExporter: Failed to initialize Pub/Sub client for project %s: %v", cfg.ProjectID, err)
		} else {
			topic := psClient.Topic(cleanTopic)
			topic.PublishSettings.ByteThreshold = 1e6
			topic.PublishSettings.CountThreshold = 100
			topic.PublishSettings.DelayThreshold = 250 * time.Millisecond
			topic.PublishSettings.Timeout = 10 * time.Second
			exp.pubsubClient = psClient
			exp.pubsubTopic = topic
			exp.enabled = true
			logger.Info("TelemetryExporter: Connected to GCP Pub/Sub topic: %s/%s", cfg.ProjectID, cleanTopic)
		}
	}

	// 2. Initialize BigQuery Client if configured for direct write
	if cfg.ProjectID != "" && cfg.BQDatasetID != "" && cfg.BQTableID != "" {
		bqClient, err := bigquery.NewClient(ctx, cfg.ProjectID)
		if err != nil {
			logger.Warn("TelemetryExporter: Failed to initialize BigQuery client for project %s: %v", cfg.ProjectID, err)
		} else {
			inserter := bqClient.Dataset(cfg.BQDatasetID).Table(cfg.BQTableID).Inserter()
			exp.bqClient = bqClient
			exp.bqInserter = inserter
			exp.enabled = true
			logger.Info("TelemetryExporter: Connected to BigQuery table: %s.%s.%s", cfg.ProjectID, cfg.BQDatasetID, cfg.BQTableID)
		}
	}

	// Start background streaming worker
	if exp.enabled {
		exp.wg.Add(1)
		go exp.workerLoop()
	}

	return exp
}

// Export asynchronously enqueues an audit event without blocking the caller.
func (e *Exporter) Export(event AuditEvent) {
	if !e.enabled || e.eventQueue == nil {
		return
	}
	if event.InstanceID == "" {
		event.InstanceID = e.instanceID
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	select {
	case e.eventQueue <- event:
	default:
		logger.Warn("TelemetryExporter: Ingestion queue full, dropping audit event to prevent edge latency degradation")
	}
}

// workerLoop processes queued events in background batches.
func (e *Exporter) workerLoop() {
	defer e.wg.Done()

	batchSize := 100
	flushInterval := 500 * time.Millisecond
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	var batch []AuditEvent

	flush := func() {
		if len(batch) == 0 {
			return
		}
		toSend := batch
		batch = nil

		// Publish to Pub/Sub
		if e.pubsubTopic != nil {
			for _, evt := range toSend {
				data, err := json.Marshal(evt)
				if err != nil {
					continue
				}
				msg := &pubsub.Message{
					Data: data,
					Attributes: map[string]string{
						"verdict":      evt.Verdict,
						"context_type": evt.ContextType,
						"method":       evt.Method,
						"instance_id":  evt.InstanceID,
					},
				}
				res := e.pubsubTopic.Publish(e.ctx, msg)
				// Handle result asynchronously
				go func(r *pubsub.PublishResult) {
					if _, err := r.Get(e.ctx); err != nil {
						logger.Debug("TelemetryExporter: Pub/Sub publish error: %v", err)
					}
				}(res)
			}
		}

		// Direct BigQuery Streaming Insert
		if e.bqInserter != nil {
			go func(items []AuditEvent) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := e.bqInserter.Put(ctx, items); err != nil {
					logger.Debug("TelemetryExporter: BigQuery streaming insert error: %v", err)
				}
			}(toSend)
		}
	}

	for {
		select {
		case <-e.ctx.Done():
			// Flush remaining
			for {
				select {
				case evt := <-e.eventQueue:
					batch = append(batch, evt)
				default:
					flush()
					return
				}
			}
		case evt := <-e.eventQueue:
			batch = append(batch, evt)
			if len(batch) >= batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// Close gracefully flushes all remaining events and shuts down clients.
func (e *Exporter) Close() error {
	if !e.enabled {
		return nil
	}
	e.cancel()
	e.wg.Wait()

	if e.pubsubTopic != nil {
		e.pubsubTopic.Stop()
	}
	if e.pubsubClient != nil {
		_ = e.pubsubClient.Close()
	}
	if e.bqClient != nil {
		_ = e.bqClient.Close()
	}
	return nil
}

// IsEnabled returns true if external Pub/Sub or BigQuery streaming is active.
func (e *Exporter) IsEnabled() bool {
	return e.enabled
}

// TargetSummary returns a human-readable string of the configured telemetry sinks.
func (e *Exporter) TargetSummary() string {
	if !e.enabled {
		return "Local in-memory buffer (No GCP export)"
	}
	var sinks []string
	if e.pubsubTopic != nil {
		sinks = append(sinks, fmt.Sprintf("Pub/Sub (%s)", e.pubsubTopicID))
	}
	if e.bqInserter != nil {
		sinks = append(sinks, fmt.Sprintf("BigQuery (%s.%s)", e.bqDatasetID, e.bqTableID))
	}
	return strings.Join(sinks, " + ")
}

// GetBigQueryConfig returns the BigQuery project, dataset, table, and active status.
func (e *Exporter) GetBigQueryConfig() (project, dataset, table string, hasClient bool) {
	return e.projectID, e.bqDatasetID, e.bqTableID, (e.bqClient != nil)
}

// ValidateReadOnlySQL checks that the SQL is a single, safe, read-only SELECT or WITH statement.
func ValidateReadOnlySQL(sql string) error {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return fmt.Errorf("SQL query cannot be empty")
	}

	// Remove trailing semicolon if present
	clean := strings.TrimSuffix(trimmed, ";")
	if strings.Contains(clean, ";") {
		return fmt.Errorf("multiple SQL statements are not permitted")
	}

	upper := strings.ToUpper(clean)
	// Must start with SELECT or WITH
	if !strings.HasPrefix(upper, "SELECT") && !strings.HasPrefix(upper, "WITH") {
		return fmt.Errorf("only read-only SELECT or WITH queries are permitted")
	}

	// Block destructive / modification DDL & DML statements
	forbidden := []string{
		"INSERT ", "UPDATE ", "DELETE ", "DROP ", "ALTER ", "CREATE ",
		"TRUNCATE ", "MERGE ", "GRANT ", "REVOKE ", "CALL ", "EXECUTE IMMEDIATE",
	}
	for _, kw := range forbidden {
		if strings.Contains(upper, kw) {
			return fmt.Errorf("destructive SQL keyword %q is forbidden in read-only mode", strings.TrimSpace(kw))
		}
	}
	return nil
}

// QueryBigQuery executes a SQL query on BigQuery and returns the rows as generic maps.
func (e *Exporter) QueryBigQuery(ctx context.Context, sql string) ([]map[string]any, error) {
	if e.bqClient == nil {
		return nil, fmt.Errorf("BigQuery client is not configured or GCP credentials not active")
	}

	if err := ValidateReadOnlySQL(sql); err != nil {
		return nil, err
	}

	q := e.bqClient.Query(sql)
	q.MaxBytesBilled = 100 * 1024 * 1024 // Cap at 100 MB per query to prevent runaway cloud costs

	it, err := q.Read(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to execute BigQuery query: %w", err)
	}

	var results []map[string]any
	for {
		var row map[string]bigquery.Value
		err := it.Next(&row)
		if err != nil {
			if strings.Contains(err.Error(), "no more items in iterator") || err.Error() == "EOF" {
				break
			}
			break
		}
		cleaned := make(map[string]any)
		for k, v := range row {
			cleaned[k] = v
		}
		results = append(results, cleaned)
	}
	return results, nil
}

// FetchRecentAuditLogs queries BigQuery for the most recent audit logs.
func (e *Exporter) FetchRecentAuditLogs(ctx context.Context, limit int) ([]AuditEvent, error) {
	if e.bqClient == nil || e.bqDatasetID == "" || e.bqTableID == "" {
		return nil, fmt.Errorf("BigQuery client not configured")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	tableRef := fmt.Sprintf("`%s.%s.%s`", e.projectID, e.bqDatasetID, e.bqTableID)
	sql := fmt.Sprintf("SELECT timestamp, method, uri, context_type, content, verdict, confidence, action_taken, reason, latency_ms, active_presets, model_name, instance_id FROM %s ORDER BY timestamp DESC LIMIT %d", tableRef, limit)

	q := e.bqClient.Query(sql)
	q.MaxBytesBilled = 50 * 1024 * 1024 // Cap at 50 MB to prevent cost spikes

	it, err := q.Read(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to query recent audit logs from BigQuery: %w", err)
	}

	var results []AuditEvent
	for {
		var evt AuditEvent
		err := it.Next(&evt)
		if err != nil {
			if errors.Is(err, iterator.Done) || strings.Contains(err.Error(), "no more items") || err.Error() == "EOF" {
				break
			}
			return results, fmt.Errorf("error reading BigQuery audit log row: %w", err)
		}
		results = append(results, evt)
	}
	return results, nil
}
