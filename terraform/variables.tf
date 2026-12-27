# Copyright 2026 Google LLC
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

variable "project_id" {
  type        = string
  description = "The GCP Project ID where resources will be deployed."
}

variable "region" {
  type        = string
  description = "The GCP region for regional resources (e.g. europe-west1, us-central1)."
  default     = "europe-west1"
}

variable "prefix" {
  type        = string
  description = "Prefix prepended to resource names."
  default     = "guarder"
}

variable "repository_id" {
  type        = string
  description = "Artifact Registry Docker repository ID."
  default     = "guarder-repo"
}

variable "callout_service_name" {
  type        = string
  description = "Name of the gRPC Callout Cloud Run service."
  default     = "guarder-service"
}

variable "callout_image" {
  type        = string
  description = "Custom container image URI for the gRPC Callout Service. If left empty, image will be built and pushed to Artifact Registry automatically."
  default     = ""
}

variable "callout_cpu" {
  type        = string
  description = "CPU limit for the Callout Cloud Run service (Minimum 4 when GPU is enabled)."
  default     = "4"
}

variable "callout_memory" {
  type        = string
  description = "Memory limit for the Callout Cloud Run service (Minimum 16Gi when GPU is enabled)."
  default     = "16Gi"
}

variable "enable_gpu" {
  type        = bool
  description = "Enable GPU accelerator on Cloud Run for Guarder Callout service."
  default     = true
}

variable "gpu_type" {
  type        = string
  description = "GPU accelerator type for Cloud Run (e.g., nvidia-l4, nvidia-tesla-t4)."
  default     = "nvidia-l4"
}

variable "gpu_count" {
  type        = string
  description = "Number of GPUs allocated to the Cloud Run container instance."
  default     = "1"
}

variable "callout_min_instances" {
  type        = number
  description = "Minimum instance count for Callout service."
  default     = 1
}

variable "callout_max_instances" {
  type        = number
  description = "Maximum instance count for Callout service (1 for single GPU quota without zonal redundancy)."
  default     = 1
}

variable "app_service_name" {
  type        = string
  description = "Name of the target application Cloud Run service protected by Service Extension."
  default     = "guarder-backend-app"
}

variable "app_image" {
  type        = string
  description = "Container image URI for the target backend application."
  default     = "us-docker.pkg.dev/cloudrun/container/hello"
}

variable "callout_timeout" {
  type        = string
  description = "Timeout duration for the Service Extension callout (e.g., 0.5s, 1s, 2s)."
  default     = "2s"
}

variable "callout_fail_open" {
  type        = bool
  description = "Whether requests should succeed if the callout server fails or times out."
  default     = false
}

variable "invoker_members" {
  type        = list(string)
  description = "List of IAM members granted roles/run.invoker on Cloud Run services. Leave empty if domain restricted sharing is active or invocation is handled via ALB."
  default     = []
}

variable "admin_api_key" {
  type        = string
  description = "Secret key required to access the Guarder Admin web console and REST APIs. If left empty, a random secret is not enforced."
  default     = ""
  sensitive   = true
}

variable "callout_model_path" {
  type        = string
  description = "LiteRT-LM model file the callout service loads, relative to /app in the image. The file must be in the repository root when the image is built."
  default     = "gemma-4-E2B-it.litertlm"
}

variable "enable_demo_site_relay" {
  type        = bool
  description = "Let the Guarder presenter view (/admin/demo) send demo requests to the protected app, both through the load balancer and directly. Intended for demo deployments only."
  default     = false
}


