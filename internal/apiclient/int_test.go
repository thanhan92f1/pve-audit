package apiclient

import (
	"encoding/json"
	"testing"
)

func TestIntUnmarshal(t *testing.T) {
	cases := map[string]int64{
		`42`:    42,
		`"42"`:  42,
		`4.0`:   4,
		`"1e3"`: 1000,
		`true`:  1,
		`false`: 0,
		`null`:  0,
		`""`:    0,
		`-7`:    -7,
	}
	for in, want := range cases {
		var i Int
		if err := json.Unmarshal([]byte(in), &i); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if int64(i) != want {
			t.Errorf("%s = %d, want %d", in, i, want)
		}
	}
	var i Int
	if err := json.Unmarshal([]byte(`"abc"`), &i); err == nil {
		t.Error("expected error for non-numeric string")
	}
}
