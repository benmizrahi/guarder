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

# Terraform configuration for GCP Cloud Run + Application Load Balancer + Service Extensions Callout (gRPC ext_proc)

terraform {
  required_version = ">= 1.3.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0.0"
    }
    null = {
      source  = "hashicorp/null"
      version = ">= 3.0.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# ==============================================================================
# 0. ENABLE REQUIRED GCP APIS
# ==============================================================================

resource "google_project_service" "gcp_services" {
  for_each = toset([
    "run.googleapis.com",
    "compute.googleapis.com",
    "networkservices.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "pubsub.googleapis.com",
    "bigquery.googleapis.com",
  ])

  project            = var.project_id
  service            = each.key
  disable_on_destroy = false
}

# ==============================================================================
# 1. ARTIFACT REGISTRY & AUTOMATIC CONTAINER BUILD
# ==============================================================================

resource "google_artifact_registry_repository" "repo" {
  depends_on = [google_project_service.gcp_services]

  location      = var.region
  repository_id = var.repository_id
  description   = "Docker repository for LLM Edge Security Service"
  format        = "DOCKER"
}

locals {
  callout_image_tag = var.callout_image != "" ? var.callout_image : "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}/${var.callout_service_name}:latest"
}

data "google_project" "project" {
  project_id = var.project_id
}

# Grant Default Compute Service Account access needed by Cloud Build
resource "google_project_iam_member" "compute_sa_cloudbuild_builder" {
  project = var.project_id
  role    = "roles/cloudbuild.builds.builder"
  member  = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

resource "google_project_iam_member" "compute_sa_storage_admin" {
  project = var.project_id
  role    = "roles/storage.admin"
  member  = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

resource "google_project_iam_member" "compute_sa_ar_writer" {
  project = var.project_id
  role    = "roles/artifactregistry.writer"
  member  = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

resource "null_resource" "build_and_push" {
  count = var.callout_image == "" ? 1 : 0

  depends_on = [
    google_artifact_registry_repository.repo,
    google_project_service.gcp_services,
    google_project_iam_member.compute_sa_cloudbuild_builder,
    google_project_iam_member.compute_sa_storage_admin,
    google_project_iam_member.compute_sa_ar_writer
  ]

  triggers = {
    image_tag = local.callout_image_tag
    code_sha1 = sha1(join("", concat(
      [for f in sort(fileset("${path.module}/..", "**/*.go")) : filesha1("${path.module}/../${f}")],
      [for f in sort(fileset("${path.module}/..", "**/*.cc")) : filesha1("${path.module}/../${f}")],
      [for f in sort(fileset("${path.module}/..", "**/*.h")) : filesha1("${path.module}/../${f}")],
      # Files embedded into the binary (presenter view, logo)
      [for f in sort(fileset("${path.module}/..", "edge_check/assets/**")) : filesha1("${path.module}/../${f}")],
      [fileexists("${path.module}/../Dockerfile") ? filesha1("${path.module}/../Dockerfile") : ""],
      [fileexists("${path.module}/../nvidia_icd.json") ? filesha1("${path.module}/../nvidia_icd.json") : ""],
      [fileexists("${path.module}/../system_instruction.txt") ? filesha1("${path.module}/../system_instruction.txt") : ""]
    )))
  }

  provisioner "local-exec" {
    command = "gcloud builds submit '${path.module}/..' --project='${var.project_id}' --tag='${local.callout_image_tag}' --timeout=3600s"
  }
}

# ==============================================================================
# 2. CALLOUT SERVICE (Cloud Run v2 - gRPC ext_proc Server)
# ==============================================================================

resource "google_cloud_run_v2_service" "callout_service" {
  depends_on = [
    google_project_service.gcp_services,
    null_resource.build_and_push
  ]

  name                 = var.callout_service_name
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  deletion_protection  = false
  invoker_iam_disabled = true
  launch_stage         = "BETA"

  scaling {
    min_instance_count = var.callout_min_instances
    max_instance_count = var.callout_max_instances
  }

  template {
    gpu_zonal_redundancy_disabled = true

    node_selector {
      accelerator = "nvidia-l4"
    }

    containers {
      image = local.callout_image_tag

      # Cloud Run expects h2c port name to support gRPC / HTTP2 over unencrypted transport inside container
      ports {
        name           = "h2c"
        container_port = 8080
      }

      resources {
        limits = {
          cpu              = "4"
          memory           = "16Gi"
          "nvidia.com/gpu" = "1"
        }
        cpu_idle          = false
        startup_cpu_boost = true
      }

      env {
        name  = "LOG_LEVEL"
        value = "INFO"
      }
      env {
        name  = "LITERT_MODEL_PATH"
        value = var.callout_model_path
      }
      env {
        name  = "SYSTEM_INSTRUCTION_FILE"
        value = "system_instruction.txt"
      }
      env {
        name  = "LITERT_BACKEND"
        value = "GPU"
      }
      env {
        name  = "GPU_ACCELERATOR"
        value = "true"
      }
      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "PUBSUB_TOPIC_ID"
        value = google_pubsub_topic.audit_topic.name
      }
      env {
        name  = "BIGQUERY_DATASET"
        value = google_bigquery_dataset.guarder_dataset.dataset_id
      }
      env {
        name  = "BIGQUERY_TABLE"
        value = google_bigquery_table.audit_logs_table.table_id
      }
      env {
        name  = "ADMIN_API_KEY"
        value = var.admin_api_key
      }
      env {
        name  = "BUILD_HASH"
        value = length(null_resource.build_and_push) > 0 ? null_resource.build_and_push[0].triggers.code_sha1 : "manual"
      }

      # Optional: lets the presenter view (/admin/demo) send each request to the
      # protected app along both paths, through the load balancer and directly.
      dynamic "env" {
        for_each = var.enable_demo_site_relay ? {
          DEMO_SITE_PROTECTED_URL = "http://${google_compute_global_address.lb_ip.address}"
          DEMO_SITE_DIRECT_URL    = google_cloud_run_v2_service.app_service.uri
        } : {}
        content {
          name  = env.key
          value = env.value
        }
      }
    }

    scaling {
      min_instance_count = var.callout_min_instances
      max_instance_count = var.callout_max_instances
    }
  }
}

# Allow invoker access to the Callout Cloud Run service
resource "google_cloud_run_v2_service_iam_member" "callout_invoker" {
  for_each = toset(var.invoker_members)

  location = google_cloud_run_v2_service.callout_service.location
  name     = google_cloud_run_v2_service.callout_service.name
  role     = "roles/run.invoker"
  member   = each.key
}

# Serverless Network Endpoint Group (NEG) for Callout Cloud Run
resource "google_compute_region_network_endpoint_group" "callout_neg" {
  depends_on = [google_project_service.gcp_services]

  name                  = "${var.prefix}-callout-neg"
  network_endpoint_type = "SERVERLESS"
  region                = var.region
  cloud_run {
    service = google_cloud_run_v2_service.callout_service.name
  }
}

# Backend Service for Callout (gRPC / HTTP2)
resource "google_compute_backend_service" "callout_backend" {
  name                  = "${var.prefix}-callout-backend"
  protocol              = "HTTP2"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  timeout_sec           = 30

  backend {
    group = google_compute_region_network_endpoint_group.callout_neg.id
  }
}

# ==============================================================================
# 3. TARGET BACKEND APPLICATION (Protected Cloud Run Service)
# ==============================================================================

resource "google_cloud_run_v2_service" "app_service" {
  depends_on = [google_project_service.gcp_services]

  name                 = var.app_service_name
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  deletion_protection  = false
  invoker_iam_disabled = true

  template {
    containers {
      image = var.app_image
      ports {
        container_port = 8080
      }
    }
  }
}

# Allow invoker access to the target app Cloud Run service
resource "google_cloud_run_v2_service_iam_member" "app_invoker" {
  for_each = toset(var.invoker_members)

  location = google_cloud_run_v2_service.app_service.location
  name     = google_cloud_run_v2_service.app_service.name
  role     = "roles/run.invoker"
  member   = each.key
}

# Serverless Network Endpoint Group (NEG) for Target App Cloud Run
resource "google_compute_region_network_endpoint_group" "app_neg" {
  depends_on = [google_project_service.gcp_services]

  name                  = "${var.prefix}-app-neg"
  network_endpoint_type = "SERVERLESS"
  region                = var.region
  cloud_run {
    service = google_cloud_run_v2_service.app_service.name
  }
}

# Backend Service for Target Application
resource "google_compute_backend_service" "app_backend" {
  name                  = "${var.prefix}-app-backend"
  protocol              = "HTTP"
  load_balancing_scheme = "EXTERNAL_MANAGED"

  backend {
    group = google_compute_region_network_endpoint_group.app_neg.id
  }
}

# ==============================================================================
# 4. EXTERNAL APPLICATION LOAD BALANCER (ALB)
# ==============================================================================

# Reserved Global External IP Address
resource "google_compute_global_address" "lb_ip" {
  depends_on = [google_project_service.gcp_services]

  name = "${var.prefix}-lb-ip"
}

# URL Map pointing to the Target Application Backend
resource "google_compute_url_map" "url_map" {
  name            = "${var.prefix}-url-map"
  default_service = google_compute_backend_service.app_backend.id
}

# HTTP Target Proxy
resource "google_compute_target_http_proxy" "http_proxy" {
  name    = "${var.prefix}-http-proxy"
  url_map = google_compute_url_map.url_map.id
}

# Global Forwarding Rule
resource "google_compute_global_forwarding_rule" "forwarding_rule" {
  name                  = "${var.prefix}-forwarding-rule"
  target                = google_compute_target_http_proxy.http_proxy.id
  port_range            = "80"
  ip_address            = google_compute_global_address.lb_ip.id
  load_balancing_scheme = "EXTERNAL_MANAGED"
}

# ==============================================================================
# 5. GCP SERVICE EXTENSIONS (LB Traffic Extension / gRPC Callout)
# ==============================================================================

resource "google_network_services_lb_traffic_extension" "callout_extension" {
  depends_on = [google_project_service.gcp_services]

  name                  = "${var.prefix}-lb-traffic-extension"
  location              = "global"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  forwarding_rules      = [google_compute_global_forwarding_rule.forwarding_rule.id]

  extension_chains {
    name = "llm-security-ext-proc-chain"

    match_condition {
      cel_expression = "true"
    }

    extensions {
      name             = "llm-edge-check-callout"
      authority        = replace(google_cloud_run_v2_service.callout_service.uri, "https://", "")
      service          = google_compute_backend_service.callout_backend.id
      timeout          = var.callout_timeout
      fail_open        = var.callout_fail_open
      supported_events = ["REQUEST_HEADERS", "REQUEST_BODY"]
    }
  }
}

# ==============================================================================
# 6. GCP PUB/SUB & BIGQUERY AUDIT TELEMETRY PIPELINE
# ==============================================================================

# Pub/Sub Topic for Guarder edge audit events
resource "google_pubsub_topic" "audit_topic" {
  depends_on = [google_project_service.gcp_services]

  name    = "${var.prefix}-audit-events"
  project = var.project_id
}

# BigQuery Dataset for Guarder security analytics
resource "google_bigquery_dataset" "guarder_dataset" {
  depends_on = [google_project_service.gcp_services]

  dataset_id                  = "guarder_telemetry"
  friendly_name               = "Guarder Security Telemetry"
  description                 = "Real-time edge security inspection audit logs and LLM threat intelligence"
  location                    = var.region
  default_table_expiration_ms = null
  delete_contents_on_destroy  = false
}

# Partitioned & Clustered BigQuery Table for Audit History
resource "google_bigquery_table" "audit_logs_table" {
  depends_on = [google_bigquery_dataset.guarder_dataset]

  dataset_id          = google_bigquery_dataset.guarder_dataset.dataset_id
  table_id            = "audit_logs"
  deletion_protection = false

  time_partitioning {
    type  = "DAY"
    field = "timestamp"
  }

  clustering = ["verdict", "context_type", "method"]

  schema = <<EOF
[
  {"name": "timestamp", "type": "TIMESTAMP", "mode": "REQUIRED", "description": "UTC timestamp of the edge inspection"},
  {"name": "method", "type": "STRING", "mode": "NULLABLE", "description": "HTTP Method (e.g. GET, POST)"},
  {"name": "uri", "type": "STRING", "mode": "NULLABLE", "description": "Target URI Path and Query String"},
  {"name": "context_type", "type": "STRING", "mode": "NULLABLE", "description": "Inspection target context (URI/Query, Header, Body)"},
  {"name": "content", "type": "STRING", "mode": "NULLABLE", "description": "Inspected payload text snippet"},
  {"name": "verdict", "type": "STRING", "mode": "REQUIRED", "description": "Verdict decision: ALLOW or BLOCK"},
  {"name": "confidence", "type": "FLOAT", "mode": "NULLABLE", "description": "AI model or filter confidence percentage (0-100)"},
  {"name": "action_taken", "type": "STRING", "mode": "NULLABLE", "description": "Enforced action (BLOCK or LOG_ONLY)"},
  {"name": "reason", "type": "STRING", "mode": "NULLABLE", "description": "Detailed explanation / security rule trigger reason"},
  {"name": "latency_ms", "type": "FLOAT", "mode": "NULLABLE", "description": "Inspection roundtrip latency in milliseconds"},
  {"name": "active_presets", "type": "STRING", "mode": "NULLABLE", "description": "Active security profile presets applied during evaluation"},
  {"name": "model_name", "type": "STRING", "mode": "NULLABLE", "description": "LiteRT model / engine name"},
  {"name": "instance_id", "type": "STRING", "mode": "NULLABLE", "description": "Cloud Run container instance hostname"},
  {"name": "data", "type": "STRING", "mode": "NULLABLE", "description": "Raw unparsed message data fallback"}
]
EOF
}

# Grant Pub/Sub Service Agent permission to stream messages directly into BigQuery
resource "google_bigquery_table_iam_member" "pubsub_bq_writer" {
  project    = var.project_id
  dataset_id = google_bigquery_dataset.guarder_dataset.dataset_id
  table_id   = google_bigquery_table.audit_logs_table.table_id
  role       = "roles/bigquery.dataEditor"
  member     = "serviceAccount:service-${data.google_project.project.number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}

# Native Pub/Sub to BigQuery Subscription (Serverless zero-maintenance streaming pipeline)
resource "google_pubsub_subscription" "audit_bq_subscription" {
  depends_on = [google_bigquery_table_iam_member.pubsub_bq_writer]

  name    = "${var.prefix}-audit-to-bigquery"
  topic   = google_pubsub_topic.audit_topic.id
  project = var.project_id

  bigquery_config {
    table               = "${var.project_id}.${google_bigquery_dataset.guarder_dataset.dataset_id}.${google_bigquery_table.audit_logs_table.table_id}"
    use_table_schema    = true
    write_metadata      = false
    drop_unknown_fields = true
  }
}

# Grant Compute SA Pub/Sub publisher permissions for Cloud Run
resource "google_project_iam_member" "compute_sa_pubsub_publisher" {
  project = var.project_id
  role    = "roles/pubsub.publisher"
  member  = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

# Grant Compute SA BigQuery Job User permissions to execute queries and create jobs
resource "google_project_iam_member" "compute_sa_bigquery_job_user" {
  project = var.project_id
  role    = "roles/bigquery.jobUser"
  member  = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}

# Grant Compute SA BigQuery Data Viewer permissions to read audit telemetry logs
resource "google_bigquery_dataset_iam_member" "compute_sa_bigquery_data_viewer" {
  project    = var.project_id
  dataset_id = google_bigquery_dataset.guarder_dataset.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = "serviceAccount:${data.google_project.project.number}-compute@developer.gserviceaccount.com"
}


