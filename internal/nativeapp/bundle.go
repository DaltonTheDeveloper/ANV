// Package nativeapp prepares owner-private native application bundles. It
// executes no application, handles no credentials and grants no owner approval.
package nativeapp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

var Err = errors.New("native owner application refused")

const binaryLimit = 128 << 20

type Manifest struct {
	Domain       string `json:"domain"`
	Version      int    `json:"version"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Profile      string `json:"profile"`
	Entry        string `json:"entry"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func entryName() string {
	if runtime.GOOS == "windows" {
		return "application.exe"
	}
	return "application"
}

func readBinary(f *os.File) ([]byte, error) {
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || !securefs.SingleLink(f) || !securefs.Private(f, false) || info.Size() <= 0 || info.Size() > binaryLimit {
		return nil, Err
	}
	if _, e := f.Seek(0, io.SeekStart); e != nil {
		return nil, Err
	}
	b, e := io.ReadAll(io.LimitReader(f, binaryLimit+1))
	if e != nil || int64(len(b)) != info.Size() {
		return nil, Err
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(info, after) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) || !securefs.Private(f, false) {
		return nil, Err
	}
	return b, nil
}

// Stage copies one explicitly reviewed native executable. The source must
// already be owner-private. No original is modified or removed on any result.
// A failed destination is retained for inspection, never recursively deleted.
func Stage(source, destination string) (result Manifest, err error) {
	// Closed labels only: never include a path, image bytes, native/provider
	// error text or a lower error's authority classification in public output.
	stage := "source admission"
	defer func() {
		if err != nil {
			result = Manifest{}
			err = fmt.Errorf("%w: %s", Err, stage)
		}
	}()
	var empty Manifest
	source, e := filepath.Abs(source)
	if e != nil {
		return empty, Err
	}
	parent, e := os.Lstat(filepath.Dir(source))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return empty, Err
	}
	sourceRoot, e := os.OpenRoot(filepath.Dir(source))
	if e != nil {
		return empty, Err
	}
	defer func() {
		if sourceRoot.Close() != nil {
			stage = "source directory closure"
			result = Manifest{}
			err = Err
		}
	}()
	if !securefs.PrivateRoot(sourceRoot) {
		return empty, Err
	}
	f, e := securefs.RelativeFile(sourceRoot, filepath.Base(source))
	if e != nil {
		return empty, Err
	}
	defer func() {
		if f.Close() != nil {
			stage = "source file closure"
			result = Manifest{}
			err = Err
		}
	}()
	stage = "source snapshot"
	data, e := readBinary(f)
	if e != nil {
		return empty, Err
	}
	stage = "source image policy"
	if binaryTarget(data, runtime.GOOS, runtime.GOARCH) != nil {
		return empty, Err
	}
	stage = "source attributes"
	if applicationAttributes(f) != nil {
		return empty, Err
	}
	stage = "destination admission"
	dest, e := securefs.NewPath(destination)
	if e != nil {
		return empty, Err
	}
	if e := securefs.MkdirPrivate(dest); e != nil {
		return empty, Err
	}
	r, e := os.OpenRoot(dest)
	if e != nil {
		return empty, Err
	}
	defer func() {
		if r.Close() != nil {
			stage = "destination directory closure"
			result = Manifest{}
			err = Err
		}
	}()
	if !securefs.PrivateRoot(r) {
		return empty, Err
	}
	manifest := Manifest{"ANV-NATIVE-APPLICATION-BUNDLE-1", 1, runtime.GOOS, runtime.GOARCH, "native-binary-1", entryName(), int64(len(data)), digest(data)}
	encoded, e := json.Marshal(manifest)
	if e != nil {
		return empty, Err
	}
	for _, item := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{manifest.Entry, data, 0500}, {"manifest.json", encoded, 0400}} {
		stage = "executable copy/open"
		if item.name == "manifest.json" {
			stage = "manifest copy/open"
		}
		out, e := securefs.OpenRootFile(r, item.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return empty, Err
		}
		n, writeErr := out.Write(item.data)
		if n != len(item.data) {
			writeErr = io.ErrShortWrite
		}
		syncErr := out.Sync()
		modeErr := out.Chmod(item.mode)
		modeSyncErr := out.Sync()
		closeErr := out.Close()
		if writeErr != nil || syncErr != nil || modeErr != nil || modeSyncErr != nil || closeErr != nil {
			suffix := "write"
			switch {
			case writeErr != nil:
			case syncErr != nil:
				suffix = "data sync"
			case modeErr != nil:
				suffix = "read-only mode"
			case modeSyncErr != nil:
				suffix = "mode sync"
			case closeErr != nil:
				suffix = "close"
			}
			stage = "executable copy/" + suffix
			if item.name == "manifest.json" {
				stage = "manifest copy/" + suffix
			}
			return empty, Err
		}
	}
	stage = "destination directory sync"
	if securefs.SyncDirectory(r) != nil {
		return empty, Err
	}
	// The source snapshot and both copied objects must still agree before a
	// complete bundle can be returned to an owner for review.
	stage = "source revalidation"
	again, e := readBinary(f)
	if e != nil || !bytes.Equal(data, again) || applicationAttributes(f) != nil {
		return empty, Err
	}
	actual, e := securefs.RelativeFile(sourceRoot, filepath.Base(source))
	if e != nil {
		return empty, Err
	}
	want, e1 := securefs.Identity(f)
	named, e2 := securefs.Identity(actual)
	closed := actual.Close()
	if e1 != nil || e2 != nil || closed != nil || want != named || !securefs.PrivateRoot(sourceRoot) {
		return empty, Err
	}
	stage = "copied bundle verification"
	bundle, e := Open(dest)
	if e != nil {
		return empty, Err
	}
	if bundle.manifest != manifest {
		bundle.Close()
		return empty, Err
	}
	if bundle.Close() != nil {
		stage = "copied bundle closure"
		return empty, Err
	}
	return manifest, nil
}

type Bundle struct {
	manifest      Manifest
	path          string
	root          *os.Root
	image         *os.File
	rootIdentity  string
	manifestBytes []byte
}

func Open(path string) (*Bundle, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, Err
	}
	r, e := os.OpenRoot(path)
	if e != nil {
		return nil, Err
	}
	b := &Bundle{root: r, path: path}
	ok := false
	defer func() {
		if !ok {
			b.Close()
		}
	}()
	if !securefs.PrivateRoot(r) {
		return nil, Err
	}
	b.rootIdentity, e = securefs.RootIdentity(r)
	if e != nil {
		return nil, Err
	}
	directory, e := r.Open(".")
	if e != nil {
		return nil, Err
	}
	entries, e := directory.ReadDir(3)
	directoryClose := directory.Close()
	if e != io.EOF && e != nil || directoryClose != nil || len(entries) != 2 {
		return nil, Err
	}
	f, e := securefs.RelativeFile(r, "manifest.json")
	if e != nil {
		return nil, Err
	}
	encoded, e := io.ReadAll(io.LimitReader(f, 4097))
	private := securefs.Private(f, false) && applicationReadOnly(f, false) && applicationAttributes(f) == nil
	closed := f.Close()
	if e != nil || closed != nil || !private || len(encoded) > 4096 {
		return nil, Err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&b.manifest) != nil {
		return nil, Err
	}
	canonical, e := json.Marshal(b.manifest)
	m := b.manifest
	if e != nil || !bytes.Equal(canonical, encoded) || m.Domain != "ANV-NATIVE-APPLICATION-BUNDLE-1" || m.Version != 1 || m.OS != runtime.GOOS || m.Architecture != runtime.GOARCH || m.Profile != "native-binary-1" || m.Entry != entryName() {
		return nil, Err
	}
	b.manifestBytes = encoded
	b.image, e = securefs.RelativeFile(r, m.Entry)
	if e != nil || b.current() != nil {
		return nil, Err
	}
	ok = true
	return b, nil
}

func (b *Bundle) Digest() string { return digest(b.manifestBytes) }

func (b *Bundle) Manifest() Manifest { return b.manifest }

func (b *Bundle) current() error {
	if b == nil || b.root == nil || b.image == nil || !securefs.PrivateRoot(b.root) {
		return Err
	}
	info, e := os.Lstat(b.path)
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Err
	}
	current, e := os.OpenRoot(b.path)
	if e != nil {
		return Err
	}
	id, e := securefs.RootIdentity(current)
	closed := current.Close()
	if e != nil || closed != nil || id != b.rootIdentity {
		return Err
	}
	dir, e := b.root.Open(".")
	if e != nil {
		return Err
	}
	entries, readErr := dir.ReadDir(3)
	closed = dir.Close()
	if readErr != nil && readErr != io.EOF || closed != nil || len(entries) != 2 {
		return Err
	}
	data, e := readBinary(b.image)
	if e != nil || !applicationReadOnly(b.image, true) || int64(len(data)) != b.manifest.Size || digest(data) != b.manifest.SHA256 || binaryTarget(data, b.manifest.OS, b.manifest.Architecture) != nil || applicationAttributes(b.image) != nil {
		return Err
	}
	actual, e := securefs.RelativeFile(b.root, b.manifest.Entry)
	if e != nil {
		return Err
	}
	a, e1 := securefs.Identity(actual)
	p, e2 := securefs.Identity(b.image)
	closed = actual.Close()
	if e1 != nil || e2 != nil || closed != nil || a != p {
		return Err
	}
	f, e := securefs.RelativeFile(b.root, "manifest.json")
	if e != nil {
		return Err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(f, 4097))
	private := securefs.Private(f, false) && applicationReadOnly(f, false) && applicationAttributes(f) == nil
	closed = f.Close()
	if readErr != nil || closed != nil || !private || !bytes.Equal(encoded, b.manifestBytes) {
		return Err
	}
	return nil
}

func (b *Bundle) Close() error {
	if b == nil {
		return nil
	}
	var image, root error
	if b.image != nil {
		image = b.image.Close()
		b.image = nil
	}
	if b.root != nil {
		root = b.root.Close()
		b.root = nil
	}
	return errors.Join(image, root)
}
