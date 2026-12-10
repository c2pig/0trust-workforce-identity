variable "cloudflare_account_id" {
  type        = string
  description = "Cloudflare account ID."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone ID for 0trust.dev."
}

variable "state_kv_namespace_id" {
  type        = string
  description = "Shared STATE_KV namespace ID."
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Deployment environment."
}

variable "gcp_project_id" {
  type        = string
  description = "GCP project ID."
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region."
}

variable "cloud_run_image" {
  type        = string
  description = "Container image URI for zerotrust-lab-workforce-identity."
}

variable "fincore_erp_image" {
  type        = string
  default     = ""
  description = "Container image URI for zerotrust-fincore-erp (defaults to cloud_run_image during bootstrap)."
}

variable "firestore_collection" {
  type        = string
  default     = "kv_state"
  description = "Firestore Native collection for session state storage."
}

variable "lab_router_secret_id" {
  type        = string
  description = "Secret Manager secret ID for LAB_ROUTER_SECRET."
}

variable "deployer_service_account_email" {
  type        = string
  description = "Deployer service account email."
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OTLP endpoint (Grafana Cloud)."
}

variable "otlp_auth_header_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID for OTLP_AUTH_HEADER."
}

variable "r2_worm_bucket_name" {
  type        = string
  default     = "0trust-workforce-worm-backups"
  description = "Cloudflare R2 bucket name for COMPLIANCE Object Lock WORM probes."
}

variable "r2_credentials_enabled" {
  type        = bool
  default     = false
  description = "Bind the R2 API secrets to the app so the delete probe calls real R2. Set true only after scripts/set-r2-secrets.sh stored both values. false = labelled SIMULATED probe."
}
