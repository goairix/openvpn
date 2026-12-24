package statedoc

import (
	"encoding/json"
	"testing"
)

func TestResourceAddressCompatibility(t *testing.T) {
	for _, input := range []string{
		`{"Resources":{"old":"10.1.0.0/24"}}`,
		`{"Resources":{"old":["10.1.0.0/24","10.2.0.1/32"]}}`,
	} {
		var state State
		if err := json.Unmarshal([]byte(input), &state); err != nil {
			t.Fatal(err)
		}
		if state.Resources["old"][0].String() != "10.1.0.0/24" {
			t.Fatal(state.Resources)
		}
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		var next State
		if err = json.Unmarshal(data, &next); err != nil || len(next.Resources["old"]) != len(state.Resources["old"]) {
			t.Fatalf("%s %v", data, err)
		}
	}
}
