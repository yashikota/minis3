package handler

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

const (
	eventHoldHeader  = "x-amz-object-lock-event-hold"
	holdDaysHeader   = eventHoldHeader + "-duration-days"
	holdYearsHeader  = eventHoldHeader + "-duration-years"
	holdFloorMessage = "The retain until date must be equal to or later than the current time plus the event hold duration."
)

func eventHoldDurationMessage(err error) string {
	switch {
	case errors.Is(err, backend.ErrEventHoldDays):
		return "Event hold duration must be at most 36500 days."
	case errors.Is(err, backend.ErrEventHoldYears):
		return "Event hold duration must be at most 100 years."
	default:
		return "Event hold duration must be a positive integer value."
	}
}

func validateEventHoldDuration(w http.ResponseWriter, d *backend.EventHoldDuration) bool {
	if d == nil {
		return true
	}
	if err := d.Validate(); err != nil {
		if errors.Is(err, backend.ErrInvalidObjectLockConfig) {
			backend.WriteDetailedError(w, 400, *malformedConfig)
		} else {
			backend.WriteError(w, 400, "InvalidArgument", eventHoldDurationMessage(err))
		}
		return false
	}
	return true
}

func validateEventHoldRetention(w http.ResponseWriter, r *backend.ObjectLockRetention) bool {
	if r.EventHold == "" && r.EventHoldDuration == nil {
		return true
	}
	if (r.EventHold != "ON" && r.EventHold != "OFF") ||
		(r.EventHold == "ON") != (r.EventHoldDuration != nil) ||
		r.Mode == "" {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return false
	}
	if !validateEventHoldDuration(w, r.EventHoldDuration) {
		return false
	}
	if r.EventHold == "ON" && r.RetainUntilDate != "" {
		if until, err := backend.ParseRetainUntilDate(
			r.RetainUntilDate,
		); err == nil &&
			until.Before(r.EventHoldDuration.Until(time.Now())) {
			invalidObjectArgument(w, "RetainUntilDate", holdFloorMessage, &r.RetainUntilDate)
			return false
		}
	}
	return true
}

func parseEventHoldHeaders(
	w http.ResponseWriter,
	h http.Header,
	opts *backend.PutObjectOptions,
) bool {
	status := h.Get(eventHoldHeader)
	days, years := h.Get(holdDaysHeader), h.Get(holdYearsHeader)
	if status == "" && days == "" && years == "" {
		return true
	}
	if status != "ON" && status != "OFF" {
		invalidObjectArgument(
			w,
			eventHoldHeader,
			"Event Hold must be either of 'ON' or 'OFF'",
			&status,
		)
		return false
	}
	if opts.RetentionMode == "" {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"x-amz-object-lock-mode is required when x-amz-object-lock-event-hold is supplied.",
		)
		return false
	}
	opts.EventHold.Status = status
	if status == "OFF" {
		if days != "" || years != "" {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Event hold duration cannot be supplied when event hold is OFF.",
			)
			return false
		}
		return true
	}
	if (days == "") == (years == "") {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"x-amz-object-lock-event-hold:ON must be supplied with exactly one event hold duration (days or years).",
		)
		return false
	}
	duration := &opts.EventHold.Duration
	name, value, unit := holdDaysHeader, days, &duration.Days
	if years != "" {
		name, value, unit = holdYearsHeader, years, &duration.Years
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		invalidObjectArgument(
			w,
			name,
			"Event hold duration must be a positive integer value.",
			&value,
		)
		return false
	}
	*unit = n
	if err := duration.Validate(); err != nil {
		invalidObjectArgument(w, name, eventHoldDurationMessage(err), &value)
		return false
	}
	if until := opts.RetainUntilDate; until != nil && until.Before(duration.Until(time.Now())) {
		const header = "x-amz-object-lock-retain-until-date"
		raw := h.Get(header)
		invalidObjectArgument(w, header, holdFloorMessage, &raw)
		return false
	}
	return true
}

func setEventHoldHeaders(h http.Header, hold backend.EventHold) {
	if hold.Status == "" {
		return
	}
	h.Set(eventHoldHeader, hold.Status)
	if hold.Duration.Days != 0 {
		h.Set(holdDaysHeader, strconv.Itoa(hold.Duration.Days))
	}
	if hold.Duration.Years != 0 {
		h.Set(holdYearsHeader, strconv.Itoa(hold.Duration.Years))
	}
}
