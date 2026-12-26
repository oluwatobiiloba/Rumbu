package main

import "testing"

func TestBase(t *testing.T) {
	for _, c := range []struct {
		tags   []string
		want   string
		frozen bool
	}{
		{nil, "", false},
		{[]string{"v0.1.0-beta.1", "v0.1.0-alpha.3"}, "v0.1.0-beta.1", false},
		{[]string{"v0.1.0-rc.1", "v0.1.0-beta.1"}, "v0.1.0-rc.1", true},
		{[]string{"v0.1.0", "v0.1.0-rc.1", "v0.1.0-beta.1"}, "v0.1.0", true},
		{[]string{"v0.2.0-alpha.1", "v0.1.0", "v0.1.0-rc.1"}, "v0.1.0", true},
	} {
		if got, frozen := base(c.tags); got != c.want || frozen != c.frozen {
			t.Errorf("base(%v) = %q, %t, want %q, %t", c.tags, got, frozen, c.want, c.frozen)
		}
	}
}

func TestBreaking(t *testing.T) {
	all := []change{
		{ID: "response-property-enum-value-added", Text: "added the new `object_exists` enum value to the `code` response property for the response status `401`"},
		{ID: "response-property-enum-value-added", Text: "added the new `secret` enum value to the `classification` response property for the response status `200`"},
		{ID: "api-path-removed-without-deprecation", Text: "api path removed without deprecation"},
	}
	if got := breaking(all); len(got) != 2 || got[0].ID != all[1].ID || got[1].ID != all[2].ID {
		t.Errorf("breaking = %v", got)
	}
}
