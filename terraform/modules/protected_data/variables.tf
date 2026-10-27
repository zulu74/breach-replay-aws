variable "prefix" {
  type = string
}

variable "break_glass_role_arns" {
  type    = list(string)
  default = []
}

variable "object_lock_retention_days" {
  type    = number
  default = 1
}
