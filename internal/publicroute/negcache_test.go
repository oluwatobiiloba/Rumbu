package publicroute

import (
	"testing"
	"time"

	"github.com/oluwatobiiloba/rumbufs/internal/key"
)

func TestNegCacheUnit(t *testing.T) {
	key.Init([]byte("negcache-test-secret"))
	clk := &clock{t: time.Unix(1000, 0)}
	c := newNegCache(time.Second, 2, clk.Now, nil)
	c.add("a")
	if !c.hit("a") || c.hit("b") {
		t.Fatal("hit/miss wrong")
	}
	clk.Add(time.Second)
	if c.hit("a") {
		t.Fatal("expired entry hit")
	}
	c.add("a")
	c.forget("a")
	if c.hit("a") {
		t.Fatal("forgotten entry hit")
	}
	c.add("a")
	c.add("b")
	c.add("c") // evicts the oldest
	if c.hit("a") {
		t.Fatal("capacity not bounded")
	}
	var nilc *negCache
	nilc.add("x")
	nilc.forget("x")
	if nilc.hit("x") {
		t.Fatal("nil cache hit")
	}
}
