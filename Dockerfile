# Copyright 2026 Google LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Stage 1: Build the Go binary and C++ Cgo wrapper
FROM golang:1.26-bookworm AS builder

# Enable automatic Go toolchain download if required by go.mod
ENV GOTOOLCHAIN=auto

# Install C++ compiler tools required for Cgo and C++17
RUN apt-get update && apt-get install -y g++ build-essential ca-certificates

WORKDIR /app

# Copy go mod and sum files first for module caching
COPY go.mod go.sum ./
RUN go mod download

# Copy full application source including local include/ and lib/
COPY . .

# Build the main executable with Cgo enabled
RUN CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -o main main.go

# Stage 2: Final runtime image
FROM debian:12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libstdc++6 \
    libvulkan1 \
    libx11-6 \
    libxext6 \
    libgl1 \
    libegl1 \
    libglvnd0 \
    && rm -rf /var/lib/apt/lists/*

# Tell the Vulkan loader about the NVIDIA driver that the GPU host mounts into
# the container at run time (/usr/local/nvidia/lib64). Without this manifest
# the loader finds no drivers and the LiteRT GPU backend cannot start. The
# manifest points at the EGL flavour of the driver: the container has no X
# display, and the GLX flavour cannot create a Vulkan instance without one.
COPY --from=builder /app/nvidia_icd.json /etc/vulkan/icd.d/nvidia_icd.json

WORKDIR /app

# Copy binary, shared libraries, SSL certs, model, and system instruction file
COPY --from=builder /app/main .
COPY --from=builder /app/lib ./lib
COPY --from=builder /app/ssl_creds ./ssl_creds
# Every model file present in the build context; LITERT_MODEL_PATH picks one.
COPY --from=builder /app/*.litertlm ./
COPY --from=builder /app/system_instruction.txt ./system_instruction.txt

# Set runtime dynamic linker search path for liblitert-lm.so and GPU drivers
ENV LD_LIBRARY_PATH=/app/lib:/usr/local/nvidia/lib64
ENV LITERT_MODEL_PATH=/app/gemma-4-E2B-it.litertlm
ENV SYSTEM_INSTRUCTION_FILE=/app/system_instruction.txt
ENV ADMIN_ADDRESS=0.0.0.0:8082

# Expose server ports (gRPC: 8080, TLS: 443, Health: 8081, Admin: 8082)
EXPOSE 443 8080 8081 8082

CMD ["./main"]

