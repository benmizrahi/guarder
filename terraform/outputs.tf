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

output "load_balancer_ip" {
  value       = google_compute_global_address.lb_ip.address
  description = "Public IP address of the Application Load Balancer."
}

output "artifact_registry_repository" {
  value       = google_artifact_registry_repository.repo.id
  description = "Resource ID of the Artifact Registry repository."
}

output "callout_image_tag" {
  value       = local.callout_image_tag
  description = "Tag of the built Callout container image."
}

output "callout_cloud_run_url" {
  value       = google_cloud_run_v2_service.callout_service.uri
  description = "Direct URI of the gRPC Callout Cloud Run service."
}

output "app_cloud_run_url" {
  value       = google_cloud_run_v2_service.app_service.uri
  description = "Direct URI of the Target Application Cloud Run service."
}

output "lb_traffic_extension_id" {
  value       = google_network_services_lb_traffic_extension.callout_extension.id
  description = "Resource ID of the deployed GCP Service Extension."
}

output "pubsub_audit_topic" {
  value       = google_pubsub_topic.audit_topic.id
  description = "Pub/Sub Topic ID streaming Guarder edge audit events."
}

output "bigquery_dataset_id" {
  value       = google_bigquery_dataset.guarder_dataset.dataset_id
  description = "BigQuery Dataset ID storing Guarder telemetry."
}

output "bigquery_audit_table" {
  value       = "${var.project_id}.${google_bigquery_dataset.guarder_dataset.dataset_id}.${google_bigquery_table.audit_logs_table.table_id}"
  description = "Full BigQuery table identifier for security analytics SQL queries."
}

