package com.sentinel.alerts.dto;

import jakarta.validation.constraints.Size;

/** @param assignee username to assign to; omit (null) to assign to yourself */
public record AssignAlertRequest(@Size(max = 64) String assignee) {
}
