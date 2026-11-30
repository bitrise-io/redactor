//go:build race

// nolint: testpackage
package redactor

// raceEnabled scales the generated-input tests down, since the race detector makes them ~20x slower.
const raceEnabled = true
