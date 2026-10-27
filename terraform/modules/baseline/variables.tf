variable "prefix" {
  type = string
}

variable "enable_config" {
  type    = bool
  default = true
}

variable "enable_securityhub" {
  type    = bool
  default = true
}

variable "create_guardduty_detector" {
  type    = bool
  default = true
}
