package com.sentinel.alerts.dto;

import jakarta.validation.constraints.NotNull;

import com.sentinel.alerts.AlertStatus;

public record ChangeStatusRequest(@NotNull AlertStatus status) {
}
