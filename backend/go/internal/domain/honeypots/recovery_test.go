package honeypots

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestRecoverCrashedService(t *testing.T) {
	for _, name := range []operation{"apache", "jail"} {
		t.Run(string(name), func(t *testing.T) {
			old := "original"
			outage := errors.New("service crashed")
			var ops []operation
			checks := 0
			err := transaction(context.Background(), []change{{"config", "original", "candidate"}}, name == "apache", name == "jail",
				func(_ string, body string) error { old = body; return nil },
				func(_ context.Context, op operation) (string, error) {
					ops = append(ops, op)
					switch op {
					case name + "-state":
						checks++
						if checks == 2 {
							return "failed\n", nil
						}
						return "active\n", nil
					case name + "-reload":
						return "", outage
					case name + "-start":
						if old != "original" {
							t.Fatal("attempt to start before restoring config")
						}
					}
					return "", nil
				})
			if !errors.Is(err, outage) || old != "original" {
				t.Fatal(err, old)
			}
			ready := name + "-state"
			if name == "jail" {
				ready = "jail-ping"
			}
			want := []operation{name + "-state", name + "-test", name + "-reload", name + "-reload", name + "-state", name + "-test", name + "-start", ready}
			if !reflect.DeepEqual(ops, want) {
				t.Fatal(ops)
			}
		})
	}
}

func TestRefuseUnsafeRecovery(t *testing.T) {
	for _, tc := range []struct {
		initial   bool
		state     string
		badConfig bool
	}{
		{false, "failed", false}, {true, "inactive", false}, {true, "unknown", false}, {true, "active", false}, {true, "failed", true},
	} {
		err := restoreService("jail-reload", tc.initial, func(_ context.Context, op operation) (string, error) {
			switch op {
			case "jail-reload":
				return "", errors.New("failed reload")
			case "jail-state":
				return tc.state, nil
			case "jail-test":
				if tc.badConfig {
					return "", errors.New("bad config")
				}
			default:
				t.Fatalf("unsafe action %s for %+v", op, tc)
			}
			return "", nil
		})
		if err == nil {
			t.Fatal(tc)
		}
	}
}

func TestIncompleteRollbackBlocksRestart(t *testing.T) {
	failure := errors.New("disk error")
	attempts := 0
	err := transaction(context.Background(), []change{{"config", "old", "new"}}, false, true, func(_, v string) error {
		if v == "old" {
			return failure
		}
		return nil
	}, func(_ context.Context, op operation) (string, error) {
		if op == "jail-reload" {
			attempts++
			return "", errors.New("reload failed")
		}
		return "active", nil
	})
	if !errors.Is(err, failure) || attempts != 1 {
		t.Fatal(err, attempts)
	}
}
