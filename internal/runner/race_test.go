//go:build race

package runner

// raceEnabled reports whether this test binary was built with the race
// detector. The sandbox helper re-executes the test binary, and the
// ThreadSanitizer runtime cannot initialise inside the restricted sandbox, so
// tests that need a real sandbox run skip under -race.
const raceEnabled = true
