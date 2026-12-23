package main

import (
	"os/exec"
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
