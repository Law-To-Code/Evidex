# Main database (made up). Near miss: nothing is planted here.
# Hosted in Frankfurt, encrypted at rest, and reachable only from inside the network.
provider "aws" {
  region = "eu-central-1"
}

resource "aws_db_instance" "hireflow_db" {
  identifier          = "hireflow-db"
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  storage_encrypted   = true
  publicly_accessible = false
}
