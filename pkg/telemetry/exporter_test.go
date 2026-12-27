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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestExporter_LocalMode(t *testing.T) {
	exp := NewExporter(Config{
		ProjectID:     "",
		PubsubTopicID: "",
		BQDatasetID:   "",
		QueueSize:     100,
	})
	defer exp.Close()

	assert.False(t, exp.IsEnabled())
	assert.Contains(t, exp.TargetSummary(), "Local in-memory buffer")

	// Exporting in local mode should be a non-blocking no-op
	exp.Export(AuditEvent{
		Timestamp: time.Now(),
		Method:    "GET",
		URI:       "/test",
		Verdict:   "ALLOW",
		LatencyMs: 1.2,
	})
}

func TestExporter_QueueNonBlocking(t *testing.T) {
	exp := &Exporter{
		enabled:    true,
		eventQueue: make(chan AuditEvent, 2),
		instanceID: "test-instance",
	}

	// Fill queue
	exp.Export(AuditEvent{Method: "POST", URI: "/1"})
	exp.Export(AuditEvent{Method: "POST", URI: "/2"})

	// Queue is full, next export should drop gracefully without deadlock or panic
	done := make(chan bool)
	go func() {
		exp.Export(AuditEvent{Method: "POST", URI: "/3"})
		done <- true
	}()

	select {
	case <-done:
		// Success, didn't block
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Export() blocked on full channel")
	}
}

func TestValidateReadOnlySQL(t *testing.T) {
	// Valid queries
	assert.NoError(t, ValidateReadOnlySQL("SELECT * FROM `guarder_telemetry.audit_logs` LIMIT 10"))
	assert.NoError(t, ValidateReadOnlySQL("SELECT count(*), verdict FROM `guarder_telemetry.audit_logs` GROUP BY verdict;"))
	assert.NoError(t, ValidateReadOnlySQL("WITH stats AS (SELECT avg(latency_ms) as l FROM `guarder_telemetry.audit_logs`) SELECT * FROM stats"))

	// Blocked / Malicious queries
	assert.Error(t, ValidateReadOnlySQL(""))
	assert.Error(t, ValidateReadOnlySQL("DROP TABLE `guarder_telemetry.audit_logs`"))
	assert.Error(t, ValidateReadOnlySQL("DELETE FROM `guarder_telemetry.audit_logs` WHERE 1=1"))
	assert.Error(t, ValidateReadOnlySQL("INSERT INTO `guarder_telemetry.audit_logs` (verdict) VALUES ('ALLOW')"))
	assert.Error(t, ValidateReadOnlySQL("UPDATE `guarder_telemetry.audit_logs` SET verdict='ALLOW'"))
	assert.Error(t, ValidateReadOnlySQL("SELECT * FROM t; DROP TABLE t;"))
}

func TestExporter_FetchRecentAuditLogs_NoClient(t *testing.T) {
	exp := &Exporter{enabled: false}
	events, err := exp.FetchRecentAuditLogs(t.Context(), 10)
	assert.Error(t, err)
	assert.Nil(t, events)
}
