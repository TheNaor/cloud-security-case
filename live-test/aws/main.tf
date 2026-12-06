terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "profile" {
  type        = string
  default     = null
  description = "AWS profile to use. Leave unset to take credentials from the environment."
}

variable "account_id" {
  type        = string
  description = "Account the profile must resolve to. Apply fails on any other account."
}

variable "region" {
  type    = string
  default = "eu-west-1"
}

provider "aws" {
  profile             = var.profile
  region              = var.region
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = { Project = "cloud-security-case-live-test" }
  }
}

locals {
  prefix = "csc"
  az     = "${var.region}a"

  instances = {
    bastion-prod     = { subnet = "public_a", public_ip = true, sg = "ssh", role = "app_data", imds = "optional" }
    batch-worker     = { subnet = "private_a", public_ip = false, sg = "ssh", role = "app_data", imds = "optional" }
    locked-down-jump = { subnet = "public_b", public_ip = true, sg = "ssh", role = "app_data", imds = "optional" }
    public-web       = { subnet = "public_a", public_ip = true, sg = "https", role = "web_assets", imds = "required" }
    sandbox-dev      = { subnet = "public_a", public_ip = true, sg = "ssh", role = "sandbox_admin", imds = "optional" }
  }

  subnets = {
    public_a  = "10.99.1.0/24"
    public_b  = "10.99.3.0/24"
    private_a = "10.99.2.0/24"
  }

  roles = {
    app_data = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Sid = "AllBuckets", Effect = "Allow", Action = "s3:*", Resource = "*" },
        { Sid = "AllSecrets", Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*" },
      ]
    })
    web_assets = jsonencode({
      Version = "2012-10-17"
      Statement = [
        { Sid = "ReadAssets", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::csc-web-assets/*" },
        { Sid = "WriteLogs", Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" },
      ]
    })
    sandbox_admin = null
  }
}

data "aws_ssm_parameter" "ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_vpc" "this" {
  cidr_block = "10.99.0.0/16"
  tags       = { Name = "${local.prefix}-vpc" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "this" {
  for_each          = local.subnets
  vpc_id            = aws_vpc.this.id
  cidr_block        = each.value
  availability_zone = local.az
  tags              = { Name = "${local.prefix}-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = "${local.prefix}-public" }
}

resource "aws_route_table_association" "public" {
  for_each       = toset(["public_a", "public_b"])
  subnet_id      = aws_subnet.this[each.key].id
  route_table_id = aws_route_table.public.id
}

resource "aws_network_acl" "no_ssh" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [aws_subnet.this["public_b"].id]

  ingress {
    rule_no    = 50
    protocol   = "tcp"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
  egress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
  tags = { Name = "${local.prefix}-no-ssh" }
}

resource "aws_security_group" "ssh" {
  name        = "${local.prefix}-ssh-anywhere"
  description = "Deliberately open SSH for the scanner live test"
  vpc_id      = aws_vpc.this.id

  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "https" {
  name        = "${local.prefix}-public-https"
  description = "Open HTTPS for the scanner live test"
  vpc_id      = aws_vpc.this.id

  ingress {
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "this" {
  for_each             = local.roles
  name                 = "${local.prefix}-${replace(each.key, "_", "-")}-role"
  permissions_boundary = each.key == "sandbox_admin" ? aws_iam_policy.sandbox_boundary.arn : null
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "this" {
  for_each = { for name, policy in local.roles : name => policy if policy != null }
  name     = "access"
  role     = aws_iam_role.this[each.key].id
  policy   = each.value
}

resource "aws_iam_policy" "sandbox_boundary" {
  name = "${local.prefix}-sandbox-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "Observability", Effect = "Allow", Action = ["logs:*", "cloudwatch:*"], Resource = "*" },
      { Sid = "SandboxBuckets", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::csc-sandbox-*/*" },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "sandbox_admin" {
  role       = aws_iam_role.this["sandbox_admin"].name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_instance_profile" "this" {
  for_each = local.roles
  name     = aws_iam_role.this[each.key].name
  role     = aws_iam_role.this[each.key].name
}

resource "aws_instance" "this" {
  for_each                    = local.instances
  ami                         = data.aws_ssm_parameter.ami.value
  instance_type               = "t4g.micro"
  subnet_id                   = aws_subnet.this[each.value.subnet].id
  associate_public_ip_address = each.value.public_ip
  vpc_security_group_ids      = [each.value.sg == "ssh" ? aws_security_group.ssh.id : aws_security_group.https.id]
  iam_instance_profile        = aws_iam_instance_profile.this[each.value.role].name

  metadata_options {
    http_tokens = each.value.imds
  }

  tags = { Name = each.key }

  lifecycle {
    ignore_changes = [ami]
  }
}

output "collect_command" {
  value = "python3 -m scanner.aws.collect --profile <profile> --region ${var.region} --expect-account ${var.account_id} -o live-snapshot.json"
}
