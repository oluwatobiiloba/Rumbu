package config

import (
	"testing"
	"time"
)

func TestSweeperSettings(t *testing.T) {
	c, _ := mustLoad(t, devEnv()...)
	if c.Sweeper != (Sweeper{MaxAge: 48 * time.Hour, Interval: time.Hour}) || !c.Stores["files"].SweepMultipart {
		t.Errorf("defaults = %+v, store %v", c.Sweeper, c.Stores["files"].SweepMultipart)
	}
	c, _ = mustLoad(t, with(devEnv(), "RUMBUFS_SWEEPER__MAX_AGE=25h", "RUMBUFS_SWEEPER__INTERVAL=10m", "RUMBUFS_STORES__FILES__SWEEP_MULTIPART=false")...)
	if c.Sweeper != (Sweeper{MaxAge: 25 * time.Hour, Interval: 10 * time.Minute}) || c.Stores["files"].SweepMultipart {
		t.Errorf("set = %+v, store %v", c.Sweeper, c.Stores["files"].SweepMultipart)
	}
	c = mustYAML(t, twoStores+"sweeper:\n  max_age: 72h\n  interval: 2h\n")
	if c.Sweeper != (Sweeper{MaxAge: 72 * time.Hour, Interval: 2 * time.Hour}) {
		t.Errorf("yaml = %+v", c.Sweeper)
	}
	for name, st := range c.Stores {
		if !st.SweepMultipart {
			t.Errorf("store %s is not swept", name)
		}
	}
	for _, kv := range [][2]string{
		{"RUMBUFS_SWEEPER__MAX_AGE", "24h59m"},
		{"RUMBUFS_SWEEPER__MAX_AGE", "0"},
		{"RUMBUFS_SWEEPER__MAX_AGE", "2d"},
		{"RUMBUFS_SWEEPER__INTERVAL", "0s"},
		{"RUMBUFS_SWEEPER__INTERVAL", "-1h"},
		{"RUMBUFS_STORES__FILES__SWEEP_MULTIPART", "maybe"},
		{"RUMBUFS_STORES__FILES__SWEEP_MULTIPART", ""},
	} {
		wantErr(t, kv[0], with(devEnv(), kv[0]+"="+kv[1])...)
	}
}
