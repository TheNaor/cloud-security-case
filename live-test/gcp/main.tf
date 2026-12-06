terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project" {
  type        = string
  description = "Throwaway GCP project. There is deliberately no default."
}

variable "region" {
  type    = string
  default = "us-central1"
}

provider "google" {
  project = var.project
  region  = var.region
  zone    = "${var.region}-a"
}

locals {
  prefix = "csc"

  accounts = {
    app-data   = ["roles/storage.objectViewer", "roles/secretmanager.secretAccessor"]
    web        = ["roles/logging.logWriter"]
    legacy-all = ["roles/editor"]
  }
  bindings = merge([
    for account, roles in local.accounts : { for role in roles : "${account}/${role}" => { account = account, role = role } }
  ]...)

  narrow_scopes = ["logging-write", "monitoring-write", "storage-ro"]

  instances = {
    bastion-prod      = { external = true, tags = ["csc-ssh"], account = "app-data", scopes = ["cloud-platform"] }
    batch-worker      = { external = false, tags = ["csc-ssh"], account = "app-data", scopes = ["cloud-platform"] }
    locked-down-jump  = { external = true, tags = ["csc-ssh", "csc-no-inbound-ssh"], account = "app-data", scopes = ["cloud-platform"] }
    public-web        = { external = true, tags = ["csc-https"], account = "web", scopes = ["cloud-platform"] }
    legacy-default-sa = { external = true, tags = ["csc-ssh"], account = "legacy-all", scopes = local.narrow_scopes }
  }
}

resource "google_project_service" "this" {
  for_each           = toset(["compute.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"])
  service            = each.key
  disable_on_destroy = false
}

resource "google_compute_network" "this" {
  name                    = "${local.prefix}-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.this]
}

resource "google_compute_subnetwork" "this" {
  name          = "${local.prefix}-a"
  network       = google_compute_network.this.id
  ip_cidr_range = "10.99.0.0/24"
}

resource "google_compute_firewall" "allow_ssh_anywhere" {
  name          = "${local.prefix}-allow-ssh-anywhere"
  description   = "Deliberately open SSH for the scanner live test"
  network       = google_compute_network.this.id
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["csc-ssh"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "deny_ssh_restricted" {
  name          = "${local.prefix}-deny-ssh-restricted"
  network       = google_compute_network.this.id
  priority      = 500
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["csc-no-inbound-ssh"]
  deny {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "allow_https" {
  name          = "${local.prefix}-allow-https"
  network       = google_compute_network.this.id
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["csc-https"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_service_account" "this" {
  for_each     = local.accounts
  account_id   = "${local.prefix}-${each.key}"
  display_name = "Scanner live test: ${each.key}"
  depends_on   = [google_project_service.this]
}

resource "google_project_iam_member" "this" {
  for_each = local.bindings
  project  = var.project
  role     = each.value.role
  member   = google_service_account.this[each.value.account].member
}

resource "google_compute_instance" "this" {
  for_each     = local.instances
  name         = each.key
  machine_type = "e2-micro"
  tags         = each.value.tags

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 10
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.this.id
    dynamic "access_config" {
      for_each = each.value.external ? [1] : []
      content {}
    }
  }

  service_account {
    email  = google_service_account.this[each.value.account].email
    scopes = each.value.scopes
  }

  metadata = {
    block-project-ssh-keys = "true"
  }
}

output "collect_command" {
  value = "python3 -m scanner.gcp.collect --project ${var.project} --account <your-gcloud-account> -o live-snapshot.json"
}
