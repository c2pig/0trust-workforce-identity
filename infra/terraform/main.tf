provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  resolved_fincore_erp_image = var.fincore_erp_image != "" ? var.fincore_erp_image : var.cloud_run_image
  kms_key_version_id         = module.kms_signer.key_version_ids["jit_caep"]
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/workforce-identity).
# ==============================================================================
module "workforce_identity_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.2.0"

  cloudflare_account_id = var.cloudflare_account_id
  cloudflare_zone_id    = var.cloudflare_zone_id
  state_kv_namespace_id = var.state_kv_namespace_id
  pages_project_name    = "0trust-workforce-identity"
  enable_custom_domain  = false

  plain_env_vars = {
    ENVIRONMENT = var.environment
  }

  secret_env_vars = {}
}

# ==============================================================================
# Plane 2 · Cryptographic Identity & GCP Cloud KMS (ECDSA P-256)
# Signs 15m JIT elevation JWTs & OpenID CAEP session-revoked SETs.
# ==============================================================================
module "kms_signer" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/kms-signer?ref=v1.2.0"

  gcp_project_id = var.gcp_project_id
  gcp_region     = var.gcp_region
  key_ring_name  = "kr-workforce-identity"

  keys = {
    jit_caep = {
      name = "key-jit-caep-es256"
    }
  }

  iam_bindings = {
    workforce-signer = {
      key    = "jit_caep"
      role   = "roles/cloudkms.signerVerifier"
      member = "serviceAccount:${module.cloud_run_lab.service_account_email}"
    }
    workforce-pubkey = {
      key    = "jit_caep"
      role   = "roles/cloudkms.publicKeyViewer"
      member = "serviceAccount:${module.cloud_run_lab.service_account_email}"
    }
    fincore-pubkey = {
      key    = "jit_caep"
      role   = "roles/cloudkms.publicKeyViewer"
      member = "serviceAccount:${module.fincore_erp.service_account_email}"
    }
  }

  labels = {
    environment = var.environment
    lab         = "workforce-identity"
  }
}

moved {
  from = google_kms_key_ring.workforce_identity
  to   = module.kms_signer.google_kms_key_ring.this
}

moved {
  from = google_kms_crypto_key.jit_caep_signer
  to   = module.kms_signer.google_kms_crypto_key.this["jit_caep"]
}

moved {
  from = google_kms_crypto_key_iam_member.workforce_kms_signer
  to   = module.kms_signer.google_kms_crypto_key_iam_member.bindings["workforce-signer"]
}

moved {
  from = google_kms_crypto_key_iam_member.workforce_kms_pubkey_viewer
  to   = module.kms_signer.google_kms_crypto_key_iam_member.bindings["workforce-pubkey"]
}

moved {
  from = google_kms_crypto_key_iam_member.fincore_kms_pubkey_viewer
  to   = module.kms_signer.google_kms_crypto_key_iam_member.bindings["fincore-pubkey"]
}

# ==============================================================================
# Plane 3a · Cloudflare R2 Bucket (WORM Backups, 1-day bucket lock)
# ==============================================================================
resource "cloudflare_r2_bucket" "worm_backups" {
  account_id = var.cloudflare_account_id
  name       = var.r2_worm_bucket_name
  location   = "APAC"
}

# Only objects under locked/ are protected; open/ is the unlocked control the "lock off" probe deletes.
# R2 has no S3 COMPLIANCE mode and ignores per-object lock headers: a bucket lock rule blocks delete and overwrite
# for the retention age, and an account admin can remove the rule.
resource "cloudflare_r2_bucket_lock" "worm_backups" {
  account_id  = var.cloudflare_account_id
  bucket_name = cloudflare_r2_bucket.worm_backups.name

  rules = [{
    id      = "worm-backups-1d"
    enabled = true
    prefix  = "locked/"
    condition = {
      type            = "Age"
      max_age_seconds = 86400
    }
  }]
}

# ==============================================================================
# Plane 3b · Downstream Protected Resource (zerotrust-fincore-erp · min=0)
# IAM-locked EXCLUSIVELY to sa-lab-workforce-identity (NO allUsers).
# ==============================================================================
module "fincore_erp" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-service?ref=v1.2.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  service_name                   = "zerotrust-fincore-erp"
  service_account_id             = "sa-fincore-erp-w2"
  service_account_display_name   = "0trust.dev FinCore ERP (workforce-identity)"
  service_account_description    = "Least-privilege runtime identity for zerotrust-fincore-erp."
  image                          = local.resolved_fincore_erp_image
  deployer_service_account_email = var.deployer_service_account_email

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "workforce-identity"
    plane       = "fincore-erp"
  }

  plain_env_vars = merge(
    {
      ENVIRONMENT         = var.environment
      OTEL_SERVICE_NAME   = "zerotrust-fincore-erp"
      GCP_KMS_KEY_VERSION = local.kms_key_version_id
    },
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {}
  )
}

resource "google_cloud_run_v2_service_iam_member" "workforce_invokes_fincore_erp" {
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = module.fincore_erp.service_name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

moved {
  from = google_service_account.fincore_erp
  to   = module.fincore_erp.google_service_account.this
}

moved {
  from = google_cloud_run_v2_service.fincore_erp
  to   = module.fincore_erp.google_cloud_run_v2_service.this
}

moved {
  from = google_service_account_iam_member.deployer_act_as_fincore_erp
  to   = module.fincore_erp.google_service_account_iam_member.deployer_act_as
}

moved {
  from = google_cloud_run_v2_service_iam_member.deployer_run_developer_fincore_erp
  to   = module.fincore_erp.google_cloud_run_v2_service_iam_member.deployer_run_developer
}

# ==============================================================================
# Plane 2 · Identity, PAM & Break-Glass BFF (zerotrust-lab-workforce-identity)
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.2.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  lab_slug                       = "workforce-identity"
  image                          = var.cloud_run_image
  environment                    = var.environment
  firestore_collection           = var.firestore_collection
  lab_router_secret_id           = var.lab_router_secret_id
  deployer_service_account_email = var.deployer_service_account_email
  max_instances                  = 1

  plain_env_vars = merge(
    {
      GCP_PROJECT_ID      = var.gcp_project_id
      GCP_REGION          = var.gcp_region
      GCP_KMS_KEY_VERSION = local.kms_key_version_id
      FINCORE_ERP_URL     = module.fincore_erp.service_uri
      R2_WORM_BUCKET      = cloudflare_r2_bucket.worm_backups.name
      R2_ACCOUNT_ID       = var.cloudflare_account_id
    },
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {}
  )

  secret_env_vars = merge(
    var.otlp_auth_header_secret_id != "" ? {
      OTLP_AUTH_HEADER = var.otlp_auth_header_secret_id
    } : {},
    # Off by default: the app uses the labelled SIMULATED probe until the two R2 secrets have a version.
    var.r2_credentials_enabled ? {
      R2_ACCESS_KEY_ID     = google_secret_manager_secret.r2_access_key_id.secret_id
      R2_SECRET_ACCESS_KEY = google_secret_manager_secret.r2_secret_access_key.secret_id
    } : {}
  )
}

# Firestore Native 1h TTL for CAEP revocations
module "caep_revocations_ttl" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/firestore-ttl?ref=v1.2.0"

  gcp_project_id = var.gcp_project_id
  collection     = "caep_revocations"
}

moved {
  from = google_firestore_field.caep_revocations_ttl
  to   = module.caep_revocations_ttl.google_firestore_field.this
}

# ==============================================================================
# R2 API credentials for the delete probe. Terraform owns only the empty secrets; values are added out of band with
# scripts/set-r2-secrets.sh (never through tfvars or chat). Then set r2_credentials_enabled = true and apply.
# ==============================================================================
resource "google_secret_manager_secret" "r2_access_key_id" {
  project   = var.gcp_project_id
  secret_id = "wi-r2-access-key-id"

  replication {
    auto {}
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "workforce-identity"
  }
}

resource "google_secret_manager_secret" "r2_secret_access_key" {
  project   = var.gcp_project_id
  secret_id = "wi-r2-secret-access-key"

  replication {
    auto {}
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "workforce-identity"
  }
}
