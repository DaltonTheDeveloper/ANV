package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAgentAuthImportRefusesNativeTTYWithoutChangingEcho(t *testing.T) {
	fd, e := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("native PTY master", e)
	}
	defer unix.Close(fd)
	if unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0) != nil {
		t.Fatal("native PTY unlock")
	}
	number, e := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if e != nil {
		t.Fatal("native PTY number", e)
	}
	slaveFD, e := unix.Open(fmt.Sprintf("/dev/pts/%d", number), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal("native PTY slave", e)
	}
	slave := os.NewFile(uintptr(slaveFD), "synthetic-auth-import-tty")
	defer slave.Close()
	before, e := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if e != nil {
		t.Fatal(e)
	}
	name := authImportDestination(t)
	var output bytes.Buffer
	if e = run(context.Background(), authImportArgs(name), slave, &output); e == nil || output.Len() != 0 {
		t.Fatal("interactive input admitted")
	}
	after, e := unix.IoctlGetTermios(slaveFD, unix.TCGETS)
	if e != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("refused terminal echo/state changed")
	}
	if _, e = os.Lstat(name); !os.IsNotExist(e) {
		t.Fatal("refused terminal created a credential")
	}
}
