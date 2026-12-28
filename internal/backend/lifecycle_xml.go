package backend

import "encoding/xml"

// S3 differentiates omitted elements from explicit zeroes, e.g. a transition
// on day zero and a filter that excludes zero-byte objects.
func lifecycleValue[T comparable](v T, present bool) *T {
	var zero T
	if !present && v == zero {
		return nil
	}
	return &v
}

func (r LifecycleRule) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type raw LifecycleRule
	return e.EncodeElement(struct {
		raw
		Prefix *string
	}{raw(r), lifecycleValue(r.Prefix, r.Filter == nil)}, start)
}

func (f LifecycleFilter) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type raw LifecycleFilter
	return e.EncodeElement(struct {
		raw
		Prefix                *string
		ObjectSizeGreaterThan *int64
	}{raw(f), lifecycleValue(f.Prefix, f.PrefixSet), lifecycleValue(f.ObjectSizeGreaterThan, f.GreaterThanSet)}, start)
}

func (f LifecycleFilterAnd) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type raw LifecycleFilterAnd
	return e.EncodeElement(struct {
		raw
		Prefix                *string
		ObjectSizeGreaterThan *int64
	}{raw(f), lifecycleValue(f.Prefix, f.PrefixSet), lifecycleValue(f.ObjectSizeGreaterThan, f.GreaterThanSet)}, start)
}

func (t LifecycleTransition) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type raw LifecycleTransition
	return e.EncodeElement(struct {
		raw
		Days *int
	}{raw(t), lifecycleValue(t.Days, t.DaysSet)}, start)
}

func (x LifecycleExpiration) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type raw LifecycleExpiration
	return e.EncodeElement(struct {
		raw
		ExpiredObjectDeleteMarker *bool
	}{raw(x), lifecycleValue(x.ExpiredObjectDeleteMarker, x.MarkerSet)}, start)
}
