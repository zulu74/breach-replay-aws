variable "prefix" {
  type = string
}

variable "lambda_zip_path" {
  type = string
}

variable "lambda_zip_hash" {
  type = string
}

variable "alarm_topic_arn" {
  description = "SNS topic notified when someone is probing for lead IDs."
  type        = string
}

variable "miss_alarm_threshold" {
  description = "Lead lookups that find nothing, per minute, before the enumeration alarm fires."
  type        = number
  default     = 5
}

variable "log_retention_days" {
  type    = number
  default = 365
}
