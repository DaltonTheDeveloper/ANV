package nativeapp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func testImage(t *testing.T) []byte {
	return testImageFor(t, runtime.GOOS, runtime.GOARCH)
}

func testImageFor(t *testing.T, platform, architecture string) []byte {
	t.Helper()
	// Race-instrumented Unix test executables can have non-system dynamic
	// dependencies. Build a real native self-contained control, rather than
	// weakening the production image policy to admit that test binary.
	base := t.TempDir()
	source := filepath.Join(base, "main.go")
	name := filepath.Join(base, "probe")
	if platform == "windows" {
		name += ".exe"
	}
	if os.WriteFile(source, []byte("package main\nfunc main() {}\n"), 0600) != nil {
		t.Fatal("probe source")
	}
	tool := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	command := exec.Command(tool, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", name, source)
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+platform, "GOARCH="+architecture, "GOFLAGS=", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local")
	if out, e := command.CombinedOutput(); e != nil {
		t.Fatalf("actual native probe build: %v: %s", e, out)
	}
	b, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if binaryTarget(b, platform, architecture) != nil {
		t.Fatal("actual native test executable not admitted by initial bundle profile")
	}
	return b
}

func privateSource(t *testing.T, image []byte) (string, string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "owner")
	if securefs.MkdirPrivate(base) != nil {
		t.Fatal("private fixture")
	}
	source := filepath.Join(base, "input")
	f, e := securefs.OpenFile(source, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	n, e := f.Write(image)
	mode := f.Chmod(0700)
	closed := f.Close()
	if e != nil || n != len(image) || mode != nil || closed != nil {
		t.Fatal("private source fixture")
	}
	return source, filepath.Join(base, "bundle")
}

func TestNativeApplicationBundleCopiesActualBinaryAndRetainsOriginal(t *testing.T) {
	image := testImage(t)
	source, destination := privateSource(t, image)
	m, e := Stage(source, destination)
	if e != nil {
		t.Fatal(e)
	}
	if m.Size != int64(len(image)) || m.SHA256 != digest(image) || m.OS != runtime.GOOS || m.Architecture != runtime.GOARCH {
		t.Fatal("native image manifest")
	}
	original, e := os.ReadFile(source)
	if e != nil || !bytes.Equal(original, image) {
		t.Fatal("original modified")
	}
	b, e := Open(destination)
	if e != nil {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(m)
	if b.Manifest() != m || b.Digest() != digest(encoded) || b.current() != nil {
		t.Fatal("copied image differs")
	}
	if b.Close() != nil || b.Close() != nil || b.current() == nil {
		t.Fatal("bundle handle lifecycle")
	}
	if _, e := Stage(source, destination); e == nil {
		t.Fatal("bundle overwritten")
	}
	original, e = os.ReadFile(source)
	if e != nil || !bytes.Equal(original, image) {
		t.Fatal("overwrite refusal changed original")
	}
}

func TestNativeApplicationBundleRefusesUnsafeObjects(t *testing.T) {
	image := testImage(t)
	modes := []string{"link", "hardlink", "malformed", "oversize", "public", "parent-public"}
	if runtime.GOOS != "windows" {
		modes = append(modes, "privileged")
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			source, destination := privateSource(t, image)
			switch mode {
			case "link":
				alias := source + "-link"
				if e := os.Symlink(source, alias); e != nil {
					t.Fatal(e)
				}
				source = alias
			case "hardlink":
				if e := os.Link(source, source+"-alias"); e != nil {
					t.Fatal(e)
				}
			case "malformed":
				if e := os.WriteFile(source, []byte("not an executable"), 0600); e != nil {
					t.Fatal(e)
				}
			case "oversize":
				if e := os.Truncate(source, binaryLimit+1); e != nil {
					t.Fatal(e)
				}
			case "privileged":
				if e := os.Chmod(source, os.ModeSetuid|0700); e != nil {
					t.Fatal(e)
				}
			case "public":
				if e := publicApplicationFixture(source); e != nil {
					t.Fatal(e)
				}
			case "parent-public":
				if e := publicApplicationFixture(filepath.Dir(source)); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := Stage(source, destination); e == nil {
				t.Fatal("unsafe source admitted")
			}
			if _, e := os.Lstat(destination); !os.IsNotExist(e) {
				t.Fatal("unsafe source produced a destination")
			}
			if _, e := os.Stat(source); e != nil {
				t.Fatal("refusal deleted original")
			}
		})
	}
}

func TestNativeApplicationBundleRevalidatesOriginalObjects(t *testing.T) {
	image := testImage(t)
	for _, mode := range []string{"bytes", "manifest", "extra", "replacement", "hardlink", "root-alias"} {
		t.Run(mode, func(t *testing.T) {
			source, destination := privateSource(t, image)
			if _, e := Stage(source, destination); e != nil {
				t.Fatal(e)
			}
			b, e := Open(destination)
			if e != nil {
				t.Fatal(e)
			}
			defer b.Close()
			if b.current() != nil {
				t.Fatal("unchanged bundle positive")
			}
			entry := filepath.Join(destination, entryName())
			switch mode {
			case "bytes":
				if os.Chmod(entry, 0700) != nil {
					t.Fatal("fixture mode")
				}
				f, e := os.OpenFile(entry, os.O_WRONLY, 0)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.WriteAt([]byte("changed"), 128)
				closed := f.Close()
				if e != nil || closed != nil {
					t.Fatal("fixture mutation")
				}
			case "manifest":
				p := filepath.Join(destination, "manifest.json")
				if os.Chmod(p, 0600) != nil || os.WriteFile(p, []byte("{}"), 0600) != nil {
					t.Fatal("fixture manifest")
				}
			case "extra":
				if os.WriteFile(filepath.Join(destination, "plugin"), []byte("unreviewed"), 0600) != nil {
					t.Fatal("fixture extra")
				}
			case "hardlink":
				if os.Link(entry, entry+"-alias") != nil {
					t.Fatal("fixture hard link")
				}
			case "replacement", "root-alias":
				retained := destination + "-retained"
				before, e := os.Lstat(destination)
				if e != nil {
					t.Fatal("original directory stat")
				}
				if e := os.Rename(destination, retained); e != nil {
					// Windows denies renaming this pinned root. Require the
					// specific sharing-violation class, unchanged custody and a
					// successful rename after closing our own bundle handles.
					if runtime.GOOS != "windows" || !errors.Is(e, syscall.Errno(32)) {
						t.Fatal("unexpected native rename refusal")
					}
					after, e := os.Lstat(destination)
					if e != nil || !os.SameFile(before, after) || b.current() != nil {
						t.Fatal("blocked rename changed bundle custody")
					}
					if _, e := os.Lstat(retained); !os.IsNotExist(e) {
						t.Fatal("blocked rename created retained path")
					}
					if b.Close() != nil || b.current() == nil {
						t.Fatal("quiescent bundle lifecycle")
					}
					if os.Rename(destination, retained) != nil {
						t.Fatal("quiescent owner rename did not succeed")
					}
					t.Log("synthetic bundle: live_rename_blocked=true unchanged_custody=true closed_authority_refused=true quiescent_rename_succeeded=true")
				} else {
					t.Log("synthetic bundle: live_rename_succeeded=true")
				}
				if mode == "replacement" {
					if securefs.MkdirPrivate(destination) != nil {
						t.Fatal("fixture replacement")
					}
				} else if e := os.Symlink(retained, destination); e != nil {
					t.Fatal(e)
				}
				if opened, e := Open(destination); e == nil {
					opened.Close()
					t.Fatal("replacement or alias reopened as bundle")
				}
				retainedBytes, e := os.ReadFile(filepath.Join(retained, entryName()))
				if e != nil || !bytes.Equal(retainedBytes, image) {
					t.Fatal("rename control changed retained executable")
				}
			}
			if b.current() == nil {
				t.Fatal("changed bundle retained authority")
			}
			original, e := os.ReadFile(source)
			if e != nil || !bytes.Equal(original, image) {
				t.Fatal("revalidation control changed original")
			}
		})
	}
}

func TestNativeApplicationImageMachineAndFormatRefusals(t *testing.T) {
	image := testImage(t)
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	if binaryTarget(image, runtime.GOOS, other) == nil || binaryTarget(image, "unsupported", runtime.GOARCH) == nil || binaryTarget([]byte("#!/bin/sh\n"), runtime.GOOS, runtime.GOARCH) == nil {
		t.Fatal("foreign image or script admitted")
	}
}

func checkApplicationAttributeRefusal(t *testing.T, set func(string) error, preserved func(string) bool) {
	t.Helper()
	image := testImage(t)
	for _, mode := range []string{"source", "entry", "manifest"} {
		t.Run(mode, func(t *testing.T) {
			source, destination := privateSource(t, image)
			target := source
			readonly := os.FileMode(0700)
			var held *Bundle
			if mode != "source" {
				if _, e := Stage(source, destination); e != nil {
					t.Fatal("attribute positive bundle", e)
				}
				var e error
				held, e = Open(destination)
				if e != nil {
					t.Fatal(e)
				}
				defer held.Close()
				target = filepath.Join(destination, entryName())
				readonly = 0500
				if mode == "manifest" {
					target = filepath.Join(destination, "manifest.json")
					readonly = 0400
				}
			}
			if os.Chmod(target, 0600) != nil || set(target) != nil || os.Chmod(target, readonly) != nil {
				t.Fatal("actual attribute positive prerequisite")
			}
			if mode == "source" {
				if _, e := Stage(source, destination); e == nil {
					t.Fatal("source attribute silently stripped")
				}
				if _, e := os.Lstat(destination); !os.IsNotExist(e) {
					t.Fatal("source attribute refusal created destination")
				}
			} else {
				if b, e := Open(destination); e == nil {
					b.Close()
					t.Fatal("bundle attribute admitted")
				}
				if held.current() == nil {
					t.Fatal("held bundle ignored changed attributes")
				}
			}
			if !preserved(target) {
				t.Fatal("original attribute changed")
			}
		})
	}
}
