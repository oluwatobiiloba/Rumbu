package transfer

import "testing"

func TestDirectParts(t *testing.T) {
	const tenThousandOf8 = 80_000 * miB
	for _, tc := range []struct {
		size, part int64
		count      int32
	}{
		{1, 8 * miB, 1},
		{8 * miB, 8 * miB, 1},
		{8*miB + 1, 8 * miB, 2},
		{tenThousandOf8, 8 * miB, 10000},
		{tenThousandOf8 + 1, 9 * miB, 8889},
		{MaxDirectPut, 8 * miB, 640},
		{MaxDirectMultipart, 525 * miB, 9987},
	} {
		if part, count := DirectParts(tc.size); part != tc.part || count != tc.count {
			t.Errorf("%d bytes: %d parts of %d, want %d of %d", tc.size, count, part, tc.count, tc.part)
		}
	}
	for size := int64(1); size <= MaxDirectMultipart; size = size*3 + 1 {
		part, count := DirectParts(size)
		if n := int64(count); n < 1 || n > 10000 || (n-1)*part >= size || n*part < size || part%miB != 0 {
			t.Errorf("%d bytes: %d parts of %d do not cover it", size, count, part)
		}
	}
}
