package sip

import "testing"

func TestDialogIDTupleDoesNotCollide(t *testing.T) {
	tuples := [][3]string{{"a", "b__c", "d"}, {"a__b", "c", "d"}, {"a", "b", "c__d"}, {"a/b", "c", "d"}, {"a", "b/c", "d"}}
	seen := make(map[string][3]string)
	for _, tuple := range tuples {
		id := DialogIDMake(tuple[0], tuple[1], tuple[2])
		if prior, ok := seen[id]; ok {
			t.Fatalf("dialog tuples %q and %q share key %q", prior, tuple, id)
		}
		seen[id] = tuple
	}
}
