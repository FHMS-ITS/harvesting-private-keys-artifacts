package main

import (
	"testing"
	"time"

	"producer"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestIsTransient(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil_not_transient", nil, false},
		{"unavailable", status.Error(codes.Unavailable, "x"), true},
		{"deadline", status.Error(codes.DeadlineExceeded, "x"), true},
		{"resource_exhausted", status.Error(codes.ResourceExhausted, "x"), true},
		{"aborted", status.Error(codes.Aborted, "x"), true},
		{"invalid_argument_fatal", status.Error(codes.InvalidArgument, "x"), false},
		{"permission_denied_fatal", status.Error(codes.PermissionDenied, "x"), false},
		{"untyped_error_transient", errPlain("connection reset by peer"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := producer.IsTransient(tc.err); got != tc.want {
				t.Errorf("isTransient(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestDefaultBackoff(t *testing.T) {
	if got := producer.DefaultBackoff(0); got != 100*time.Millisecond {
		t.Errorf("attempt 0 = %v, want 100ms", got)
	}
	if got := producer.DefaultBackoff(1); got != 200*time.Millisecond {
		t.Errorf("attempt 1 = %v, want 200ms", got)
	}
	for _, attempt := range []int{20, 60, 1000} {
		if got := producer.DefaultBackoff(attempt); got != 30*time.Second {
			t.Errorf("attempt %d = %v, want the 30s cap", attempt, got)
		}
	}
	if got := producer.DefaultBackoff(-5); got != 100*time.Millisecond {
		t.Errorf("attempt -5 = %v, want 100ms (clamped to 0)", got)
	}
}

type errPlain string

func (e errPlain) Error() string { return string(e) }
