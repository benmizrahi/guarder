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

package main

import (
	"os"

	"github.com/benmizrahi/guarder/edge_check"
	"github.com/benmizrahi/guarder/internal/server"
	"github.com/benmizrahi/guarder/pkg/litert"
	"github.com/benmizrahi/guarder/pkg/logger"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	_ "github.com/joho/godotenv/autoload"
)

// EdgeCheckService defines the interface that all edge check services must implement.
type EdgeCheckService interface {
	extproc.ExternalProcessorServer
}

func getEnv(key, defaultValue string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultValue
}

func main() {
	logger.SetLevelFromEnv()
	logger.Info("Starting LLM Edge Security service (LOG_LEVEL=%s)", os.Getenv("LOG_LEVEL"))

	modelPath := getEnv("LITERT_MODEL_PATH", "gemma-4-E2B-it.litertlm")
	defaultBackend := "CPU"
	if os.Getenv("GPU_ACCELERATOR") == "true" || os.Getenv("LITERT_BACKEND") == "GPU" {
		defaultBackend = "GPU"
	}
	backend := getEnv("LITERT_BACKEND", defaultBackend)
	systemInstructionFile := getEnv("SYSTEM_INSTRUCTION_FILE", getEnv("SYSTEM_INSTRUCTION_PATH", ""))

	litertEngine, err := litert.NewEngine(modelPath, backend)
	if err != nil || litertEngine == nil {
		logger.Fatal("Could not initialize LiteRT-LM C++ engine (model: %s, backend: %s): %v", modelPath, backend, err)
	}
	defer litertEngine.Close()
	if litertEngine.IsStub() {
		logger.Warn("LiteRT-LM model did NOT load (model: %s, backend: %s). Serving verdicts from the built-in keyword stub, not from a model.", modelPath, backend)
	} else {
		logger.Info("LiteRT-LM C++ Engine initialized (model: %s, backend: %s)", modelPath, backend)
	}

	edgeCheckService := edge_check.NewEdgeCheckCalloutServiceWithEngine(litertEngine)
	// Do the model's one-time start-up work now rather than on the first request.
	edgeCheckService.Warmup()
	if systemInstructionFile != "" {
		if err := edgeCheckService.LoadSystemInstructionFromFile(systemInstructionFile); err != nil {
			logger.Error("Could not load system instruction file %s: %v. Using default active security profiles.", systemInstructionFile, err)
		}
	}

	var customService EdgeCheckService = edgeCheckService

	config := server.Config{
		SecureAddress:        getEnv("SECURE_ADDRESS", "0.0.0.0:443"),
		InsecureAddress:      getEnv("INSECURE_ADDRESS", "0.0.0.0:8080"),
		HealthCheckAddress:   getEnv("HEALTH_CHECK_ADDRESS", "0.0.0.0:8081"),
		CertFile:             getEnv("CERT_FILE", "ssl_creds/localhost.crt"),
		KeyFile:              getEnv("KEY_FILE", "ssl_creds/localhost.key"),
		EnableTLS:            os.Getenv("ENABLE_TLS") == "true",
		EnableInsecureServer: true,
	}

	adminAddress := getEnv("ADMIN_ADDRESS", "0.0.0.0:8082")
	adminServer := edge_check.NewAdminServer(adminAddress, edgeCheckService)

	calloutServer := server.NewCalloutServer(config)

	if cloudRunPort := os.Getenv("PORT"); cloudRunPort != "" {
		// Cloud Run mode: multiplex gRPC + Admin Panel on the single port assigned by Cloud Run
		logger.Info("Running in Cloud Run mode (PORT=%s). Starting multiplexed gRPC + Admin server on 0.0.0.0:%s", cloudRunPort, cloudRunPort)
		go calloutServer.StartMultiplexedServer("0.0.0.0:"+cloudRunPort, customService, adminServer.Handler())
	} else {
		// Standalone / Docker Compose mode: start individual servers on separate ports
		logger.Info("Running in Standalone mode. Starting individual gRPC and Admin servers.")
		go calloutServer.StartGRPC(customService)
		go calloutServer.StartInsecureGRPC(customService)
		go calloutServer.StartHealthCheck()
		go adminServer.Start()
	}

	// Block forever or handle signals as needed
	select {}
}
