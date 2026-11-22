//go:build race

package wal

// raceEnabled relaxes timing-derived test bounds: the race runtime
// inflates scheduling stagger far past production shape.
const raceEnabled = true
