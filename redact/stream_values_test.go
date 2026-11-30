package redact

import (
	"errors"
	"testing"
)

func TestNewStreamRefusesRegisteredValues(t *testing.T) {
	t.Parallel()
	for name, r := range map[string]*Redactor{
		"value":       New(Options{Values: []string{keyPassword}}),
		"environment": New(Options{Environment: []string{"API_TOKEN=privateCanaryX91"}}),
	} {
		stream, err := NewStream(r)
		if !errors.Is(err, ErrStreamValues) || stream != nil {
			t.Fatalf("%s: got %v, %v; want ErrStreamValues and no stream", name, stream, err)
		}
	}
}

func TestNewStreamTakesTheBuiltInRules(t *testing.T) {
	t.Parallel()
	for name, r := range map[string]*Redactor{
		"nil":     nil,
		"default": New(Options{}),
		"mask":    New(Options{Mask: "[hidden]"}),
	} {
		stream, err := NewStream(r)
		if err != nil || stream == nil {
			t.Fatalf("%s: got %v, %v", name, stream, err)
		}
		got := stream.RedactChunk("{\"password\":\"privateCanaryX91\"}\n") + stream.Flush()
		if want := "{\"password\":\"***\"}\n"; got != want {
			t.Fatalf("%s: got %q, want %q", name, got, want)
		}
	}
}
