package ttl

import (
	"testing"
)

func BenchmarkIsExpired(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = IsExpired(now-100, 60)
	}
}

func BenchmarkRemainingTTL_Fresh(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = RemainingTTL(now, 300, 60)
	}
}

func BenchmarkRemainingTTL_Stale(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = RemainingTTL(now-400, 300, 60)
	}
}

func BenchmarkCanServeExpired(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = CanServeExpired(now-400, 300, 3600)
	}
}

func BenchmarkShouldPrefetch(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = ShouldPrefetch(now-200, 300, 50)
	}
}

func BenchmarkElapsed(b *testing.B) {
	now := NowUnix()
	b.ResetTimer()
	for b.Loop() {
		_ = Elapsed(now - 60)
	}
}
