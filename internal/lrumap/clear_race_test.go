package lrumap

import (
	"sync"
	"testing"
)

// TestConcurrentGetClear races the lock-free read index against Clear: a
// replaced read field (Clear) must not race a concurrent Get's field load.
func TestConcurrentGetClear(t *testing.T) {
	m := NewSharded[string, int](1024)
	for i := range 100 {
		m.Set(string(rune('a'+i))+"example.com.", i)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A concurrent Clear makes the entry legitimately absent
				// for the re-Set window; only a wrong value is a defect.
				if v, ok := m.Get("aexample.com."); ok && v != 0 {
					panic("bad value")
				}
			}
		})
	}
	for range 50 {
		m.Clear()
		for i := range 100 {
			m.Set(string(rune('a'+i))+"example.com.", i)
		}
	}
	close(stop)
	wg.Wait()
}
