// Copyright 2026 Google LLC.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package litert_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/benmizrahi/guarder/pkg/litert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLiteRTEngine(t *testing.T) {
	modelPath := testModelPath(t)

	engine, err := litert.NewEngine(modelPath, "CPU")
	require.NoError(t, err)
	require.NotNil(t, engine)

	defer engine.Close()

	response, err := engine.Generate("Hello from Envoy server body request")
	require.NoError(t, err)
	assert.NotEmpty(t, response)

	// Verify close behavior
	engine.Close()
	_, err = engine.Generate("Hello again")
	assert.Error(t, err)
}

// testModelPath returns a model to test with, or skips the test: Gemma 4 E2B,
// the model Guarder runs. Set LITERT_TEST_MODEL to try a different one.
func testModelPath(t *testing.T) string {
	t.Helper()
	if custom := os.Getenv("LITERT_TEST_MODEL"); custom != "" {
		return custom
	}
	for _, candidate := range []string{"../../gemma-4-E2B-it.litertlm"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Skip("no model file present locally")
	return ""
}

func TestGenerateEarly(t *testing.T) {
	engine, err := litert.NewEngine(testModelPath(t), "CPU")
	require.NoError(t, err)
	defer engine.Close()
	if engine.IsStub() {
		t.Skip("model did not load; streaming is not exercised by the keyword stub")
	}

	// The beginning arrives first, and the full answer starts with it.
	pending, err := engine.GenerateEarly("Reply with one short sentence about the sea.", 5)
	require.NoError(t, err)
	t.Logf("early=%q finished=%v", pending.Early, pending.Finished)
	full := pending.Finish(false)
	t.Logf("full=%q", full)
	assert.NotEmpty(t, full)
	assert.True(t, strings.HasPrefix(full, pending.Early), "full answer should start with the early text")
	assert.Equal(t, full, pending.Finish(false), "Finish is repeatable")

	// Cancelling stops generation early and leaves the engine usable.
	pending, err = engine.GenerateEarly("Write a very long, detailed essay of at least one thousand words about the history of the sea.", 5)
	require.NoError(t, err)
	start := time.Now()
	cancelled := pending.Finish(true)
	t.Logf("cancelled after %v with %d chars (early %d chars)", time.Since(start), len(cancelled), len(pending.Early))

	answer, err := engine.Generate("Hello again")
	require.NoError(t, err)
	assert.NotEmpty(t, answer)
}
