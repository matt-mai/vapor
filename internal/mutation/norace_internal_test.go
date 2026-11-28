//go:build linux && !race

package mutation

// raceDetectorOn reports whether the test binary is built with the race detector,
// whose shadow memory cannot boot under the small data limit the OOM child needs.
const raceDetectorOn = false
