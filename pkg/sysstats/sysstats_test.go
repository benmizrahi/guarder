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

package sysstats

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGetSystemStats(t *testing.T) {
	stats := GetSystemStats("CPU")

	// CPU checks
	assert.GreaterOrEqual(t, stats.CPU.UtilizationPercent, 0.0)
	assert.Greater(t, stats.CPU.Cores, 0)
	assert.Greater(t, stats.CPU.Goroutines, 0)

	// Memory checks
	assert.Greater(t, stats.Memory.AllocMB, 0.0)
	assert.Greater(t, stats.Memory.SysMB, 0.0)

	// GPU checks
	assert.NotEmpty(t, stats.GPU.DeviceName)
	assert.Equal(t, "CPU", stats.GPU.Backend)

	// Runtime checks
	assert.NotEmpty(t, stats.Runtime.OS)
	assert.NotEmpty(t, stats.Runtime.Arch)
	assert.GreaterOrEqual(t, stats.Runtime.UptimeSeconds, int64(0))
}

func TestGetSystemStats_GPUBackend(t *testing.T) {
	stats := GetSystemStats("GPU")
	assert.NotEmpty(t, stats.GPU.DeviceName)
	assert.Equal(t, "GPU", stats.GPU.Backend)
}
