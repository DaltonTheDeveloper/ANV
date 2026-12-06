//go:build darwin

package ownerterminal

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinRestoreClassifiesAlreadyReadFieldsAndRequiresExactCanonicalPending(t *testing.T) {
	original := unix.Termios{Iflag: unix.ICRNL, Oflag: unix.OPOST, Cflag: unix.CS8, Lflag: unix.ICANON | unix.ECHO, Ispeed: 9600, Ospeed: 9600}
	original.Cc[unix.VMIN], original.Cc[unix.VTIME] = 1, 2
	for _, mode := range []string{"equal", "pendin", "vmin", "vtime", "both-controls", "combined", "iflag", "oflag", "cflag", "lflag", "ispeed", "ospeed", "other-control", "pendin-and-other", "removed-pendin", "already-raw"} {
		t.Run(mode, func(t *testing.T) {
			before, got := original, original
			expected := "other-fields"
			switch mode {
			case "equal":
				expected = "equal"
			case "pendin":
				got.Lflag |= unix.PENDIN
				expected = "pendin-only"
			case "vmin":
				got.Cc[unix.VMIN]++
				expected = "vmin-vtime-only"
			case "vtime":
				got.Cc[unix.VTIME]++
				expected = "vmin-vtime-only"
			case "both-controls":
				got.Cc[unix.VMIN]++
				got.Cc[unix.VTIME]++
				expected = "vmin-vtime-only"
			case "combined":
				got.Lflag |= unix.PENDIN
				got.Cc[unix.VMIN]++
				expected = "pendin-vmin-vtime-only"
			case "iflag":
				got.Iflag ^= unix.IGNBRK
			case "oflag":
				got.Oflag ^= unix.OPOST
			case "cflag":
				got.Cflag ^= unix.PARENB
			case "lflag":
				got.Lflag ^= unix.ECHO
			case "ispeed":
				got.Ispeed++
			case "ospeed":
				got.Ospeed++
			case "other-control":
				got.Cc[unix.VEOF]++
			case "pendin-and-other":
				got.Lflag |= unix.PENDIN
				got.Cc[unix.VEOF]++
			case "removed-pendin":
				before.Lflag |= unix.PENDIN
				expected = "pendin-only"
			case "already-raw":
				before.Lflag &^= unix.ICANON
				got = before
				got.Lflag |= unix.PENDIN
				expected = "pendin-only"
			}
			if value := darwinRestoreDifference(before, got); value != expected {
				t.Fatal("closed difference class", value, expected)
			}
			if darwinCanonicalRestorePending(before, got) != (mode == "pendin") {
				t.Fatal("canonical settlement adopted a different native state")
			}
			if before != original && mode != "removed-pendin" && mode != "already-raw" {
				t.Fatal("original structure mutated")
			}
		})
	}
	// Every independently mutable field must be exact even if PENDIN was added.
	for _, change := range []func(*unix.Termios){
		func(x *unix.Termios) { x.Iflag++ }, func(x *unix.Termios) { x.Oflag++ }, func(x *unix.Termios) { x.Cflag++ },
		func(x *unix.Termios) { x.Lflag ^= unix.ECHO }, func(x *unix.Termios) { x.Lflag ^= 1 << 60 }, func(x *unix.Termios) { x.Ispeed++ }, func(x *unix.Termios) { x.Ospeed++ },
	} {
		got := original
		got.Lflag |= unix.PENDIN
		change(&got)
		if darwinCanonicalRestorePending(original, got) {
			t.Fatal("other-field mismatch masked")
		}
	}
	for at := range original.Cc {
		got := original
		got.Lflag |= unix.PENDIN
		got.Cc[at]++
		if darwinCanonicalRestorePending(original, got) {
			t.Fatal("control character mismatch masked")
		}
	}
}
