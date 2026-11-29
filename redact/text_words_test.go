package redact

import (
	"testing"
)

type wordCase struct {
	name, input, want string
}

func runWordCases(t *testing.T, cases []wordCase) {
	t.Helper()
	r := New(Options{})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := r.Redact(c.input); got != c.want {
				t.Fatalf("Redact(%q) = %q, want %q", c.input, got, c.want)
			}
		})
	}
}

func TestSecretSetRuleStaysScoped(t *testing.T) {
	t.Parallel()
	runWordCases(t, []wordCase{
		{
			"value outside secret set",
			"devsy env set REGION --value us-east-1",
			"devsy env set REGION --value us-east-1",
		},
		{"bare value flag", "--value us-east-1", "--value us-east-1"},
		{"value equals flag", "--value=us-east-1", "--value=us-east-1"},
		{
			"secrets plural",
			"devsy secrets set X --value v1v2v3v4",
			"devsy secrets set X --value v1v2v3v4",
		},
		{"set word only", "secret setup X --value v1v2v3v4", "secret setup X --value v1v2v3v4"},
		{"no value", "devsy secret set X --value", "devsy secret set X --value"},
		{"next flag", "devsy secret set X --value --global", "devsy secret set X --value --global"},
		{
			"longer flag",
			"devsy secret set X --value-from file.txt",
			"devsy secret set X --value-from file.txt",
		},
		{
			"positional value",
			"devsy secret set X hunter2xyz-UNREG",
			"devsy secret set X hunter2xyz-UNREG",
		},
		{"prose", "retry secret set or use env delete", "retry secret set or use env delete"},
	})
}
