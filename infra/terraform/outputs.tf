output "pages_project_name" {
  value = module.workforce_identity_pages.pages_project_name
}

output "cloud_run_service_url" {
  value = module.cloud_run_lab.service_uri
}

output "fincore_erp_service_url" {
  value       = google_cloud_run_v2_service.fincore_erp.uri
  description = "IAM-locked zerotrust-fincore-erp Cloud Run v2 URI."
}

output "kms_crypto_key_id" {
  value       = google_kms_crypto_key.jit_caep_signer.id
  description = "GCP Cloud KMS ECDSA P-256 signing key resource ID."
}

output "r2_worm_bucket_name" {
  value       = cloudflare_r2_bucket.worm_backups.name
  description = "Cloudflare R2 bucket for COMPLIANCE Object Lock WORM probes."
}
