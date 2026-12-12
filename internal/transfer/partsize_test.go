package transfer

import (
	"errors"
	"testing"
)

const mib = 1 << 20

func TestPartSizeFor(t *testing.T) {
	cases := []struct {
		size int64
		want int64
		err  error
	}{
		{-1, 8 * mib, nil},
		{0, 8 * mib, nil},
		{1, 8 * mib, nil},
		{10000 * 8 * mib, 8 * mib, nil},
		{10000*8*mib + 1, 9 * mib, nil},
		{10000 * 16 * mib, 16 * mib, nil},
		{10000*16*mib + 1, 0, ErrTooLarge},
	}
	for _, tc := range cases {
		got, err := PartSizeFor(tc.size, 10000)
		if !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("PartSizeFor(%d) = %d, %v; want %d, %v", tc.size, got, err, tc.want, tc.err)
		}
	}
}

func TestPartSizeForSmallMaxParts(t *testing.T) {
	if _, err := PartSizeFor(33*mib, 2); !errors.Is(err, ErrTooLarge) {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
	if got, err := PartSizeFor(32*mib, 2); err != nil || got != 16*mib {
		t.Errorf("got %d, %v", got, err)
	}
}
