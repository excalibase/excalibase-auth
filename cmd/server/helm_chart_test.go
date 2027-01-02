package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The chart must not render more than one replica that each count the limits
// on their own (EXC-1195).
const (
	twoReplicas   = "replicaCount=2"
	autoscalingOn = "autoscaling.enabled=true"
)

func TestChartRefusesSeveralReplicasWithoutASharedStore(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	const store = "rateLimit.sharedStore.existingSecret=limiter"
	cases := []struct {
		name    string
		set     []string
		refused bool
	}{
		{"one replica", nil, false},
		{"two replicas", []string{twoReplicas}, true},
		{"two replicas with the store", []string{twoReplicas, store}, false},
		{"autoscaling", []string{autoscalingOn}, true},
		{"autoscaling with the store", []string{autoscalingOn, store}, false},
		{"autoscaling held at one", []string{autoscalingOn, "autoscaling.maxReplicas=1"}, false},
		{"two replicas with limits off", []string{twoReplicas, "rateLimit.enabled=false"}, false},
		{"two replicas, the store in extraEnv", []string{twoReplicas, "extraEnv[0].name=RATE_LIMIT_DATABASE_URL_FILE", "extraEnv[0].value=/s/url"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"template", "auth", "../../helm/excalibase-auth"}
			for _, set := range tc.set {
				args = append(args, "--set", set)
			}
			out, err := exec.Command("helm", args...).CombinedOutput()
			if refused := err != nil; refused != tc.refused {
				t.Fatalf("refused = %v, want %v:\n%s", refused, tc.refused, out)
			}
			if tc.refused && !strings.Contains(string(out), "rateLimit.sharedStore.existingSecret") {
				t.Fatalf("refused without naming the value to set:\n%s", out)
			}
		})
	}
}

// The chart hands on the addresses a hook may not call, and says so while the list is empty (EXC-1646).
func TestChartCarriesTheAddressesAHookMayNotCall(t *testing.T) {
	chart := chartWithItsNoteRendered(t)
	const inExtraEnv = "extraEnv[0].name=AUTH_HOOKS_DENY_CIDRS"
	cases := []struct {
		name   string
		set    []string
		list   string
		noted  bool
		beside string
	}{
		{"nothing set", nil, "", true, ""},
		{"two ranges", []string{`hooks.denyCIDRs=203.0.113.7/32\,2001:db8::7/128`}, "203.0.113.7/32,2001:db8::7/128", false, ""},
		{"only extraEnv", []string{inExtraEnv, "extraEnv[0].value=198.51.100.0/24"}, "", false, "value: 198.51.100.0/24"},
		{"both set", []string{"hooks.denyCIDRs=203.0.113.7/32", inExtraEnv, "extraEnv[0].value=198.51.100.0/24"}, "203.0.113.7/32", false, "value: 198.51.100.0/24"},
		{"an empty extraEnv hides the list", []string{"hooks.denyCIDRs=203.0.113.7/32", inExtraEnv, "extraEnv[0].value="}, "203.0.113.7/32", true, ""},
		{"extraEnv from a Secret", []string{inExtraEnv, "extraEnv[0].valueFrom.secretKeyRef.name=deny"}, "", false, "name: deny"},
		{"values of an older install", []string{"hooks=null"}, "", true, ""},
		{"another name in extraEnv", []string{"extraEnv[0].name=LOG_LEVEL", "extraEnv[0].value=debug"}, "", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"template", "auth", chart}
			for _, set := range tc.set {
				args = append(args, "--set", set)
			}
			raw, err := exec.Command("helm", args...).CombinedOutput()
			if err != nil {
				t.Fatalf("does not render: %v\n%s", err, raw)
			}
			out := string(raw)
			if !strings.Contains(out, `AUTH_HOOKS_DENY_CIDRS: "`+tc.list+`"`) || !strings.Contains(out, tc.beside) {
				t.Errorf("the list is not handed on as %q", tc.list)
			}
			if noted := strings.Contains(out, "AUTH_HOOKS_DENY_CIDRS is empty"); noted != tc.noted {
				t.Errorf("noted = %v, want %v", noted, tc.noted)
			}
		})
	}
}

// chartWithItsNoteRendered is a copy of the chart whose closing note is a ConfigMap: helm template leaves NOTES.txt out.
func chartWithItsNoteRendered(t *testing.T) string {
	t.Helper()
	chart := filepath.Join(t.TempDir(), "chart")
	if err := os.CopyFS(chart, os.DirFS("../../helm/excalibase-auth")); err != nil {
		t.Fatal(err)
	}
	note, err := os.ReadFile(filepath.Join(chart, "templates", "NOTES.txt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := `{{- define "note" }}` + string(note) + "{{ end }}\nkind: ConfigMap\ndata:\n  note: {{ include \"note\" . | quote }}\n"
	if err := os.WriteFile(filepath.Join(chart, "templates", "note.yaml"), []byte(seen), 0o600); err != nil {
		t.Fatal(err)
	}
	return chart
}
