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

package server

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/benmizrahi/guarder/pkg/logger"
	extproc "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/reflection"
)

// Config defines the configuration settings for CalloutServer.
type Config struct {
	SecureAddress        string
	InsecureAddress      string
	HealthCheckAddress   string
	CertFile             string
	KeyFile              string
	EnableTLS            bool
	EnableInsecureServer bool
}

// HandlerRegistry maps each ext_proc processing phase to a handler function.
type HandlerRegistry struct {
	RequestHeadersHandler   func(*extproc.HttpHeaders) (*extproc.ProcessingResponse, error)
	ResponseHeadersHandler  func(*extproc.HttpHeaders) (*extproc.ProcessingResponse, error)
	RequestBodyHandler      func(*extproc.HttpBody) (*extproc.ProcessingResponse, error)
	ResponseBodyHandler     func(*extproc.HttpBody) (*extproc.ProcessingResponse, error)
	RequestTrailersHandler  func(*extproc.HttpTrailers) (*extproc.ProcessingResponse, error)
	ResponseTrailersHandler func(*extproc.HttpTrailers) (*extproc.ProcessingResponse, error)
}

// GRPCCalloutService provides the base implementation of ExternalProcessorServer.
type GRPCCalloutService struct {
	Handlers HandlerRegistry
}

// Process handles incoming processing stream from Envoy.
func (s *GRPCCalloutService) Process(stream extproc.ExternalProcessor_ProcessServer) error {
	for {
		req, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		var resp *extproc.ProcessingResponse
		var handlerErr error

		switch r := req.Request.(type) {
		case *extproc.ProcessingRequest_RequestHeaders:
			if s.Handlers.RequestHeadersHandler != nil {
				resp, handlerErr = s.Handlers.RequestHeadersHandler(r.RequestHeaders)
			} else {
				resp, handlerErr = s.HandleRequestHeaders(r.RequestHeaders)
			}
		case *extproc.ProcessingRequest_ResponseHeaders:
			if s.Handlers.ResponseHeadersHandler != nil {
				resp, handlerErr = s.Handlers.ResponseHeadersHandler(r.ResponseHeaders)
			} else {
				resp, handlerErr = s.HandleResponseHeaders(r.ResponseHeaders)
			}
		case *extproc.ProcessingRequest_RequestBody:
			logger.Debug("GRPCCalloutService: Received ProcessingRequest_RequestBody")
			if s.Handlers.RequestBodyHandler != nil {
				resp, handlerErr = s.Handlers.RequestBodyHandler(r.RequestBody)
			} else {
				resp, handlerErr = s.HandleRequestBody(r.RequestBody)
			}
		case *extproc.ProcessingRequest_ResponseBody:
			if s.Handlers.ResponseBodyHandler != nil {
				resp, handlerErr = s.Handlers.ResponseBodyHandler(r.ResponseBody)
			} else {
				resp, handlerErr = s.HandleResponseBody(r.ResponseBody)
			}
		case *extproc.ProcessingRequest_RequestTrailers:
			if s.Handlers.RequestTrailersHandler != nil {
				resp, handlerErr = s.Handlers.RequestTrailersHandler(r.RequestTrailers)
			} else {
				resp, handlerErr = s.HandleRequestTrailers(r.RequestTrailers)
			}
		case *extproc.ProcessingRequest_ResponseTrailers:
			if s.Handlers.ResponseTrailersHandler != nil {
				resp, handlerErr = s.Handlers.ResponseTrailersHandler(r.ResponseTrailers)
			} else {
				resp, handlerErr = s.HandleResponseTrailers(r.ResponseTrailers)
			}
		}

		if handlerErr != nil {
			return handlerErr
		}

		if resp != nil {
			if err := stream.Send(resp); err != nil {
				return err
			}
		}
	}
}

// HandleRequestHeaders default handler returning an empty response for request headers.
func (s *GRPCCalloutService) HandleRequestHeaders(headers *extproc.HttpHeaders) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extproc.HeadersResponse{},
		},
	}, nil
}

// HandleResponseHeaders default handler returning an empty response for response headers.
func (s *GRPCCalloutService) HandleResponseHeaders(headers *extproc.HttpHeaders) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_ResponseHeaders{
			ResponseHeaders: &extproc.HeadersResponse{},
		},
	}, nil
}

// HandleRequestBody default handler returning an empty response for request body.
func (s *GRPCCalloutService) HandleRequestBody(body *extproc.HttpBody) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_RequestBody{
			RequestBody: &extproc.BodyResponse{},
		},
	}, nil
}

// HandleResponseBody default handler returning an empty response for response body.
func (s *GRPCCalloutService) HandleResponseBody(body *extproc.HttpBody) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_ResponseBody{
			ResponseBody: &extproc.BodyResponse{},
		},
	}, nil
}

// HandleRequestTrailers default handler returning an empty response for request trailers.
func (s *GRPCCalloutService) HandleRequestTrailers(trailers *extproc.HttpTrailers) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_RequestTrailers{
			RequestTrailers: &extproc.TrailersResponse{},
		},
	}, nil
}

// HandleResponseTrailers default handler returning an empty response for response trailers.
func (s *GRPCCalloutService) HandleResponseTrailers(trailers *extproc.HttpTrailers) (*extproc.ProcessingResponse, error) {
	return &extproc.ProcessingResponse{
		Response: &extproc.ProcessingResponse_ResponseTrailers{
			ResponseTrailers: &extproc.TrailersResponse{},
		},
	}, nil
}

// CalloutServer manages gRPC server lifecycle and health checks.
type CalloutServer struct {
	config  Config
	tlsCert *tls.Certificate
}

// NewCalloutServer constructs a new CalloutServer.
func NewCalloutServer(config Config) *CalloutServer {
	s := &CalloutServer{config: config}
	if config.EnableTLS && config.CertFile != "" && config.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(config.CertFile, config.KeyFile)
		if err != nil {
			logger.Fatal("failed to load TLS cert/key: %v", err)
		}
		s.tlsCert = &cert
	}
	return s
}

// StartGRPC starts a TLS-secured gRPC server.
func (s *CalloutServer) StartGRPC(service extproc.ExternalProcessorServer) {
	if !s.config.EnableTLS {
		return
	}
	lis, err := net.Listen("tcp", s.config.SecureAddress)
	if err != nil {
		logger.Fatal("failed to listen on %s: %v", s.config.SecureAddress, err)
	}
	var opts []grpc.ServerOption
	if s.tlsCert != nil {
		creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{*s.tlsCert}})
		opts = append(opts, grpc.Creds(creds))
	}
	grpcServer := grpc.NewServer(opts...)
	extproc.RegisterExternalProcessorServer(grpcServer, service)
	reflection.Register(grpcServer)
	logger.Info("Starting TLS gRPC server on %s", s.config.SecureAddress)
	if err := grpcServer.Serve(lis); err != nil {
		logger.Fatal("failed to serve TLS gRPC: %v", err)
	}
}

// StartInsecureGRPC starts a plain TCP gRPC server.
func (s *CalloutServer) StartInsecureGRPC(service extproc.ExternalProcessorServer) {
	if !s.config.EnableInsecureServer {
		return
	}
	lis, err := net.Listen("tcp", s.config.InsecureAddress)
	if err != nil {
		logger.Fatal("failed to listen on %s: %v", s.config.InsecureAddress, err)
	}
	grpcServer := grpc.NewServer()
	extproc.RegisterExternalProcessorServer(grpcServer, service)
	reflection.Register(grpcServer)
	logger.Info("Starting insecure gRPC server on %s", s.config.InsecureAddress)
	if err := grpcServer.Serve(lis); err != nil {
		logger.Fatal("failed to serve insecure gRPC: %v", err)
	}
}

// StartHealthCheck starts an HTTP health check server.
func (s *CalloutServer) StartHealthCheck() {
	if s.config.HealthCheckAddress == "" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	logger.Info("Starting health check server on %s", s.config.HealthCheckAddress)
	if err := http.ListenAndServe(s.config.HealthCheckAddress, mux); err != nil {
		logger.Fatal("failed to serve health check: %v", err)
	}
}

// StartMultiplexedServer starts an h2c server that multiplexes gRPC traffic and HTTP traffic (Admin Panel / Health Check) on a single port.
func (s *CalloutServer) StartMultiplexedServer(address string, service extproc.ExternalProcessorServer, httpMux http.Handler) {
	grpcServer := grpc.NewServer()
	extproc.RegisterExternalProcessorServer(grpcServer, service)
	reflection.Register(grpcServer)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcServer.ServeHTTP(w, r)
		} else if httpMux != nil {
			httpMux.ServeHTTP(w, r)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	})

	h2cHandler := h2c.NewHandler(handler, &http2.Server{})
	server := &http.Server{
		Addr:    address,
		Handler: h2cHandler,
	}

	logger.Info("Starting multiplexed gRPC + HTTP server on %s", address)
	if err := server.ListenAndServe(); err != nil {
		logger.Fatal("failed to serve multiplexed server on %s: %v", address, err)
	}
}
