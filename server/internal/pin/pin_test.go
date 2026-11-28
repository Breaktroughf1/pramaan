package pin

import (
	"errors"
	"testing"
	"time"
)

func TestStrength(t *testing.T) {
	for _, p := range []string{"0000", "1234", "9876", "7890", "1212", "123123", "2580", "12a4", "123"} {
		if CheckStrength(p) == nil {
			t.Errorf("%s accepted", p)
		}
	}
	for _, p := range []string{"4719", "839201", "50721938"} {
		if err := CheckStrength(p); err != nil {
			t.Errorf("%s rejected: %v", p, err)
		}
	}
}

func TestVerifyLockout(t *testing.T) {
	h, err := Hash("4719")
	if err != nil {
		t.Fatal(err)
	}
	st := &State{Hash: h}
	now := time.Unix(1_800_000_000, 0)
	pol := Policy{MaxFailures: 3, BaseLockout: time.Minute, MaxLockout: 10 * time.Minute}
	if err := Verify(st, "4719", now, pol); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := Verify(st, "1111", now, pol); !errors.Is(err, ErrInvalid) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := Verify(st, "1111", now, pol); !errors.Is(err, ErrLocked) {
		t.Fatalf("third failure should lock: %v", err)
	}
	if err := Verify(st, "4719", now.Add(30*time.Second), pol); !errors.Is(err, ErrLocked) {
		t.Fatal("correct PIN accepted while locked")
	}
	// Second lockout doubles.
	later := now.Add(61 * time.Second)
	for i := 0; i < 3; i++ {
		_ = Verify(st, "1111", later, pol)
	}
	if got := st.LockedUntil.Sub(later); got != 2*time.Minute {
		t.Errorf("second lockout %v, want 2m", got)
	}
	if err := Verify(st, "4719", later.Add(3*time.Minute), pol); err != nil {
		t.Errorf("unlock after lockout: %v", err)
	}
}
