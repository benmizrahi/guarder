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
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SystemStats holds hardware and runtime utilization statistics.
type SystemStats struct {
	CPU     CPUStats     `json:"cpu"`
	GPU     GPUStats     `json:"gpu"`
	Memory  MemoryStats  `json:"memory"`
	Runtime RuntimeStats `json:"runtime"`
}

// CPUStats contains CPU utilization data.
type CPUStats struct {
	UtilizationPercent float64 `json:"utilization_percent"`
	Cores              int     `json:"cores"`
	Goroutines         int     `json:"goroutines"`
}

// GPUStats contains GPU utilization and accelerator information.
type GPUStats struct {
	Available          bool    `json:"available"`
	DeviceName         string  `json:"device_name"`
	UtilizationPercent float64 `json:"utilization_percent"`
	MemoryUsedMB       float64 `json:"memory_used_mb"`
	MemoryTotalMB      float64 `json:"memory_total_mb"`
	TemperatureC       float64 `json:"temperature_c"`
	Backend            string  `json:"backend"`
}

// MemoryStats contains host and process memory metrics.
type MemoryStats struct {
	AllocMB float64 `json:"alloc_mb"`
	SysMB   float64 `json:"sys_mb"`
	RssMB   float64 `json:"rss_mb"`
}

// RuntimeStats contains OS and uptime details.
type RuntimeStats struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// CPUSampler tracks rolling CPU utilization.
type CPUSampler struct {
	mu          sync.Mutex
	lastTotal   uint64
	lastIdle    uint64
	lastUsage   float64
	lastSampled time.Time
	startTime   time.Time
}

var globalSampler = newCPUSampler()

func newCPUSampler() *CPUSampler {
	s := &CPUSampler{
		startTime: time.Now(),
	}
	s.sample()
	return s
}

func (s *CPUSampler) sample() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	// Cache sample if called within 250ms
	if now.Sub(s.lastSampled) < 250*time.Millisecond && s.lastUsage >= 0 {
		return s.lastUsage
	}

	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		s.lastSampled = now
		return s.lastUsage
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 4 && fields[0] == "cpu" {
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle and iowait
					idle += v
				}
			}

			if s.lastTotal > 0 && total > s.lastTotal {
				deltaTotal := total - s.lastTotal
				deltaIdle := idle - s.lastIdle
				if deltaTotal > deltaIdle {
					deltaBusy := deltaTotal - deltaIdle
					s.lastUsage = (float64(deltaBusy) / float64(deltaTotal)) * 100.0
				} else {
					s.lastUsage = 0.0
				}
			}

			s.lastTotal = total
			s.lastIdle = idle
			s.lastSampled = now
			break
		}
	}

	return s.lastUsage
}

func getProcessRSS() float64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) >= 2 {
		pages, err := strconv.ParseFloat(fields[1], 64)
		if err == nil {
			pageSize := float64(os.Getpagesize())
			return (pages * pageSize) / (1024 * 1024)
		}
	}
	return 0
}

func queryGPU(configuredBackend string) GPUStats {
	stats := GPUStats{
		Backend: configuredBackend,
	}
	if stats.Backend == "" {
		stats.Backend = "CPU"
	}

	// Try querying nvidia-smi if available
	out, err := exec.Command("nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader,nounits").Output()
	if err == nil && len(out) > 0 {
		line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
		parts := strings.Split(line, ",")
		if len(parts) >= 5 {
			stats.Available = true
			stats.DeviceName = strings.TrimSpace(parts[0])
			if u, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil {
				stats.UtilizationPercent = u
			}
			if mUsed, err := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64); err == nil {
				stats.MemoryUsedMB = mUsed
			}
			if mTotal, err := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64); err == nil {
				stats.MemoryTotalMB = mTotal
			}
			if temp, err := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64); err == nil {
				stats.TemperatureC = temp
			}
			return stats
		}
	}

	// If nvidia-smi is not available or failed:
	if strings.EqualFold(configuredBackend, "GPU") || strings.Contains(strings.ToUpper(configuredBackend), "GPU") {
		stats.Available = true
		stats.DeviceName = "LiteRT GPU Accelerator (" + configuredBackend + ")"
		stats.UtilizationPercent = 0.0
	} else {
		stats.Available = false
		stats.DeviceName = "CPU Native Engine (No GPU)"
		stats.UtilizationPercent = 0.0
	}

	return stats
}

// GetSystemStats collects real-time CPU, GPU, Memory, and Runtime statistics.
func GetSystemStats(configuredBackend string) SystemStats {
	cpuUsage := globalSampler.sample()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	uptime := int64(time.Since(globalSampler.startTime).Seconds())

	return SystemStats{
		CPU: CPUStats{
			UtilizationPercent: cpuUsage,
			Cores:              runtime.NumCPU(),
			Goroutines:         runtime.NumGoroutine(),
		},
		GPU: queryGPU(configuredBackend),
		Memory: MemoryStats{
			AllocMB: float64(m.Alloc) / (1024 * 1024),
			SysMB:   float64(m.Sys) / (1024 * 1024),
			RssMB:   getProcessRSS(),
		},
		Runtime: RuntimeStats{
			OS:            runtime.GOOS,
			Arch:          runtime.GOARCH,
			UptimeSeconds: uptime,
		},
	}
}
