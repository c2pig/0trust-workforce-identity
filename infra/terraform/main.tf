provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  resolved_fincore_erp_image = var.fincore_erp_image != "" ? var.fincore_erp_image : var.cloud_run_image
  kms_key_version_id         = "${google_kms_crypto_key.jit_caep_signer.id}/cryptoKeyVersions/1"
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/workforce-identity).
# ==============================================================================
module "workforce_identity_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.1.0"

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
resource "google_kms_key_ring" "workforce_identity" {
  project  = var.gcp_project_id
  name     = "kr-workforce-identity"
  location = var.gcp_region
}

resource "google_kms_crypto_key" "jit_caep_signer" {
  name     = "key-jit-caep-es256"
  key_ring = google_kms_key_ring.workforce_identity.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "workforce-identity"
  }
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
resource "google_service_account" "fincore_erp" {
  project      = var.gcp_project_id
  account_id   = "sa-fincore-erp-w2"
  display_name = "0trust.dev FinCore ERP (workforce-identity)"
  description  = "Least-privilege runtime identity for zerotrust-fincore-erp."
}

resource "google_cloud_run_v2_service" "fincore_erp" {
  project             = var.gcp_project_id
  name                = "zerotrust-fincore-erp"
  location            = var.gcp_region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "workforce-identity"
    plane       = "fincore-erp"
  }

  template {
    service_account = google_service_account.fincore_erp.email
    timeout         = "30s"

    scaling {
      min_instance_count = 0
      max_instance_count = 2
    }

    containers {
      image = local.resolved_fincore_erp_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 0
        timeout_seconds       = 3
        period_seconds        = 5
        failure_threshold     = 10
      }

      env {
        name  = "ENVIRONMENT"
        value = var.environment
      }
      env {
        name  = "OTEL_SERVICE_NAME"
        value = "zerotrust-fincore-erp"
      }
      env {
        name  = "GCP_KMS_KEY_VERSION"
        value = local.kms_key_version_id
      }

      dynamic "env" {
        for_each = var.otlp_endpoint != "" ? [var.otlp_endpoint] : []
        content {
          name  = "OTLP_ENDPOINT"
          value = env.value
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [
      template[0].containers[0].image,
    ]
  }
}

# ==============================================================================
# Plane 2 · Identity, PAM & Break-Glass BFF (zerotrust-lab-workforce-identity)
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.1.0"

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
      FINCORE_ERP_URL     = google_cloud_run_v2_service.fincore_erp.uri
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

# IAM: ONLY zerotrust-lab-workforce-identity SA can invoke zerotrust-fincore-erp.
resource "google_cloud_run_v2_service_iam_member" "workforce_invokes_fincore_erp" {
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.fincore_erp.name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# IAM: Keyless GCP Cloud KMS signing for 15m JIT JWTs & CAEP SETs.
resource "google_kms_crypto_key_iam_member" "workforce_kms_signer" {
  crypto_key_id = google_kms_crypto_key.jit_caep_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

resource "google_kms_crypto_key_iam_member" "workforce_kms_pubkey_viewer" {
  crypto_key_id = google_kms_crypto_key.jit_caep_signer.id
  role          = "roles/cloudkms.publicKeyViewer"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# The ERP reads the public key of the JIT signing key itself (read access to this key only).
resource "google_kms_crypto_key_iam_member" "fincore_kms_pubkey_viewer" {
  crypto_key_id = google_kms_crypto_key.jit_caep_signer.id
  role          = "roles/cloudkms.publicKeyViewer"
  member        = "serviceAccount:${google_service_account.fincore_erp.email}"
}

# Firestore Native 1h TTL for CAEP revocations
resource "google_firestore_field" "caep_revocations_ttl" {
  project    = var.gcp_project_id
  database   = "(default)"
  collection = "caep_revocations"
  field      = "expireAt"

  ttl_config {}
}

# Scoped Deployer IAM for GitHub Actions CI/CD (zerotrust-fincore-erp)
resource "google_service_account_iam_member" "deployer_act_as_fincore_erp" {
  count              = var.deployer_service_account_email != "" ? 1 : 0
  service_account_id = google_service_account.fincore_erp.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${var.deployer_service_account_email}"
}

resource "google_cloud_run_v2_service_iam_member" "deployer_run_developer_fincore_erp" {
  count    = var.deployer_service_account_email != "" ? 1 : 0
  project  = var.gcp_project_id
  location = var.gcp_region
  name     = google_cloud_run_v2_service.fincore_erp.name
  role     = "roles/run.developer"
  member   = "serviceAccount:${var.deployer_service_account_email}"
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
