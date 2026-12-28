package backend

import "testing"

func TestTransitionMinimumSize(t *testing.T) {
	t.Parallel()
	b := &Bucket{
		LifecycleConfiguration: &LifecycleConfiguration{
			TransitionDefaultMinimumObjectSize: "all_storage_classes_128K",
		},
	}
	obj := &Object{Size: 1024}
	if transitionSizeAllowed(b, LifecycleRule{}, obj, "GLACIER") {
		t.Fatal("transition of small object without filter")
	}
	if !transitionSizeAllowed(
		b,
		LifecycleRule{Filter: &LifecycleFilter{ObjectSizeGreaterThan: 1}},
		obj,
		"GLACIER",
	) {
		t.Fatal("explicit size filter ignored")
	}
	b.LifecycleConfiguration.TransitionDefaultMinimumObjectSize = "varies_by_storage_class"
	if !transitionSizeAllowed(b, LifecycleRule{}, obj, "GLACIER") ||
		transitionSizeAllowed(b, LifecycleRule{}, obj, "STANDARD_IA") {
		t.Fatal("incorrect storage class threshold")
	}
}
