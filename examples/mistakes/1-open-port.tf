# the app's door, open to the whole internet
resource "aws_vpc_security_group_ingress_rule" "today_only" {
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 8080
  to_port           = 8080
}
