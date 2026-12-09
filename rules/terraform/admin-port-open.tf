resource "aws_security_group" "bastion" {
  name = "bastion"
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    # ruleid: berite.terraform.admin-port-open
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 443
    to_port   = 443
    protocol  = "tcp"
    # ok: berite.terraform.admin-port-open
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    # ok: berite.terraform.admin-port-open
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    # ok: berite.terraform.admin-port-open
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp" {
  type              = "ingress"
  from_port         = 3000
  to_port           = 4000
  protocol          = "tcp"
  security_group_id = aws_security_group.win.id
  # ruleid: berite.terraform.admin-port-open
  ipv6_cidr_blocks = ["::/0"]
}

resource "aws_security_group_rule" "out" {
  type              = "egress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  security_group_id = aws_security_group.win.id
  # ok: berite.terraform.admin-port-open
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_vpc_security_group_ingress_rule" "all" {
  security_group_id = aws_security_group.win.id
  ip_protocol       = "-1"
  from_port         = 0
  to_port           = 0
  # ruleid: berite.terraform.admin-port-open
  cidr_ipv4 = "0.0.0.0/0"
}

resource "google_compute_firewall" "ssh" {
  name    = "allow-ssh"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22", "80"]
  }
  # ruleid: berite.terraform.admin-port-open
  source_ranges = ["0.0.0.0/0"]
}

resource "google_compute_firewall" "web" {
  name    = "allow-web"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
  # ok: berite.terraform.admin-port-open
  source_ranges = ["0.0.0.0/0"]
}

resource "azurerm_network_security_rule" "rdp" {
  name                        = "rdp"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  # ruleid: berite.terraform.admin-port-open
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
  destination_port_range      = "3389"
  resource_group_name         = "rg"
  network_security_group_name = "nsg"
}

resource "azurerm_network_security_rule" "office" {
  name                        = "ssh-office"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  # ok: berite.terraform.admin-port-open
  source_address_prefix       = "203.0.113.0/24"
  destination_address_prefix  = "*"
  destination_port_range      = "22"
  resource_group_name         = "rg"
  network_security_group_name = "nsg"
}

resource "azurerm_network_security_group" "vm" {
  name                = "vm"
  location            = "westeurope"
  resource_group_name = "rg"
  security_rule {
    name                       = "ssh"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    # ruleid: berite.terraform.admin-port-open
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "ssh-deny"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    # ok: berite.terraform.admin-port-open
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}
