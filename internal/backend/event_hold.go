package backend

import (
	"errors"
	"time"
)

// EventHold keeps a version protected until explicitly released. While active,
// the remaining retention cannot be shorter than Duration, even if a fixed
// retain-until date was also supplied.
type EventHold struct {
	Status   string
	Duration EventHoldDuration
}

type EventHoldDuration struct {
	Days  int `xml:"Days,omitempty"`
	Years int `xml:"Years,omitempty"`
}

var (
	ErrEventHoldDays  = errors.New("event hold exceeds maximum days")
	ErrEventHoldYears = errors.New("event hold exceeds maximum years")
)

func (d EventHoldDuration) Validate() error {
	switch {
	case (d.Days == 0) == (d.Years == 0):
		return ErrInvalidObjectLockConfig
	case d.Days < 0 || d.Years < 0:
		return ErrInvalidRetentionPeriod
	case d.Days > 36500:
		return ErrEventHoldDays
	case d.Years > 100:
		return ErrEventHoldYears
	}
	return nil
}

func (d EventHoldDuration) Until(now time.Time) time.Time {
	return now.UTC().Truncate(time.Second).AddDate(d.Years, 0, d.Days)
}

func (h EventHold) valid() bool {
	switch h.Status {
	case "ON":
		return h.Duration.Validate() == nil
	case "", "OFF":
		return h.Duration == (EventHoldDuration{})
	}
	return false
}

// EffectiveRetainUntil is computed at read time. Never update a stored
// version from a read, and never replace its later fixed deadline.
func (obj *Object) EffectiveRetainUntil(now time.Time) *time.Time {
	if obj.EventHold.Status == "ON" {
		floor := obj.EventHold.Duration.Until(now)
		if obj.RetainUntilDate == nil || obj.RetainUntilDate.Before(floor) {
			return &floor
		}
	}
	return obj.RetainUntilDate
}

// retentionChange computes both the stored fixed deadline and the hold state
// before modifying the version. OFF freezes the current moving deadline.
func (obj *Object) retentionChange(
	r *ObjectLockRetention,
	now time.Time,
) (EventHold, *time.Time, error) {
	var until *time.Time
	if r.RetainUntilDate != "" {
		t, err := ParseRetainUntilDate(r.RetainUntilDate)
		if err != nil {
			return EventHold{}, nil, ErrInvalidRequest
		}
		t = t.UTC().Truncate(time.Second)
		until = &t
	}
	next := EventHold{Status: r.EventHold}
	if r.EventHoldDuration != nil {
		next.Duration = *r.EventHoldDuration
	}
	if !next.valid() || (r.EventHold != "" && r.Mode == "") ||
		(r.EventHold != "ON" && r.EventHoldDuration != nil) {
		return EventHold{}, nil, ErrInvalidObjectLockConfig
	}
	if obj.EventHold.Status == "ON" && r.EventHold == "" {
		return EventHold{}, nil, ErrObjectLocked
	}
	switch next.Status {
	case "ON":
		if until != nil && until.Before(next.Duration.Until(now)) {
			return EventHold{}, nil, ErrInvalidRequest
		}
	case "OFF":
		if obj.EventHold.Status == "ON" {
			floor := obj.EffectiveRetainUntil(now)
			if until == nil || until.Before(*floor) {
				until = floor
			}
		}
	}
	if next.Status != "ON" && (r.Mode == "") != (until == nil) {
		return EventHold{}, nil, ErrInvalidObjectLockConfig
	}
	return next, until, nil
}
