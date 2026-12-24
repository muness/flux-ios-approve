package main

import "testing"

// A reader with no finger enrolled must not count, or such a computer would
// never ask the phone.
func TestOnlyAnEnrolledFingerCounts(t *testing.T) {
	const device = "found 1 devices\nDevice at /net/reactivated/Fprint/Device/0\nUsing device /net/reactivated/Fprint/Device/0\n"
	for name, tt := range map[string]struct {
		out  string
		want bool
	}{
		"enrolled":   {device + "Fingerprints for user u on Sensor (press):\n - #0: left-index-finger\n", true},
		"no finger":  {device + "User u has no fingers enrolled for Sensor.\n", false},
		"no readers": {"No devices available\n", false},
	} {
		if got := listsFinger(tt.out); got != tt.want {
			t.Errorf("%s: listsFinger = %v, want %v", name, got, tt.want)
		}
	}
}
