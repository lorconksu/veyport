package strictjson

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type strictTree struct {
	Value int           `json:"value"`
	Next  *strictTree   `json:"next,omitempty"`
	List  []*strictTree `json:"list,omitempty"`
}

func TestDecodeRejectsMalformedNestedTypesAndDepth(t *testing.T) {
	for _, raw := range []string{
		`{"value":`, `{"value":1,`, `{"value":{}}`, `{"value":[]}`,
		`{"value":"1"}`, `{"value":1.5}`, `{"next":{"value":`,
		`{"list":[{"value":1},`, `{"list":[{"value":true}]}`,
		`{"list":{}}`, `{"next":[]}`, `{"value":1} null`,
		strings.Repeat(`{"next":`, 34) + `{}` + strings.Repeat(`}`, 34),
	} {
		var out strictTree
		if err := Decode([]byte(raw), &out, 4096); !errors.Is(err, ErrSchema) {
			t.Fatalf("malformed/deep input accepted: %q: %v", raw, err)
		}
	}
	for _, dst := range []any{nil, strictTree{}, (*strictTree)(nil)} {
		if Decode([]byte(`{}`), dst, 4096) == nil {
			t.Fatal("unusable destination accepted")
		}
	}
	var out strictTree
	if Decode(nil, &out, 4096) == nil {
		t.Fatal("empty record accepted")
	}
	if err := Decode([]byte(`{"next":{"value":2},"list":[{"value":3}]}`), &out, 4096); err != nil || out.Next.Value != 2 || len(out.List) != 1 || out.List[0].Value != 3 {
		t.Fatal("valid nested structure rejected", err)
	}
}

func TestDecodePreservesExactExportedFieldNames(t *testing.T) {
	type PublicFields struct {
		Event string `json:"event"`
	}
	type document struct {
		PublicFields
		Count   int
		Ignored string `json:"-"`
		private string
		At      time.Time `json:"at"`
	}
	var d document
	if err := Decode([]byte(`{"event":"event-1","Count":2,"at":"2026-10-11T00:00:00Z"}`), &d, 4096); err != nil || d.Event != "event-1" || d.Count != 2 || d.At.IsZero() {
		t.Fatal("valid exact schema rejected", err)
	}
	for _, raw := range []string{`{"Ignored":"secret"}`, `{"private":"secret"}`, `{"count":2}`, `{"at":{}}`, `{"event":"one","event":"two"}`} {
		if Decode([]byte(raw), &d, 4096) == nil {
			t.Fatalf("unknown/aliased field accepted: %s", raw)
		}
	}
}
