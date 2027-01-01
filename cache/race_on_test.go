//go:build race

package cache

// raceDetectorActive: allocation probes are meaningless under the race
// detector (its shadow allocations inflate every AllocsPerRun count), so
// the zero-alloc pins skip instead of reporting a phantom regression.
const raceDetectorActive = true
