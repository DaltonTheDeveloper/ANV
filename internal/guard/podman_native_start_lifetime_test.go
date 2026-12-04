package guard

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/DaltonTheDeveloper/ANV/internal/securefs"
)

func TestV2NativeStartProcessDeathBoundaries(t *testing.T) {
	if stage := os.Getenv("ANV_V2_NATIVE_START_HELPER"); stage != "" {
		j, e := createV2Journal(os.Getenv("ANV_V2_NATIVE_START_STATE"), v2TestBinding())
		if e != nil {
			t.Fatal(e)
		}
		defer j.close()
		v2Starting(t, j)
		stop := func() {
			fmt.Println("native-start-stop-" + stage)
			if _, e := bufio.NewReader(os.Stdin).ReadByte(); e != nil {
				t.Fatal("helper input unexpectedly closed")
			}
			t.Fatal("helper unexpectedly resumed")
		}
		if stage == "before-open" {
			stop()
		}
		switch stage {
		case "created":
			open := j.ops.open
			j.ops.open = func(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
				f, e := open(root, name, flags, mode)
				if e == nil {
					stop()
				}
				return f, e
			}
		case "partial", "complete-unsynced":
			j.ops.write = func(f *os.File, b []byte) (int, error) {
				n := len(b)
				if stage == "partial" {
					n /= 2
				}
				n, e := f.Write(b[:n])
				if e != nil {
					t.Fatal(e)
				}
				stop()
				return n, e
			}
		case "file-synced":
			j.ops.sync = func(f *os.File) error {
				if e := f.Sync(); e != nil {
					t.Fatal(e)
				}
				stop()
				return nil
			}
		case "file-closed":
			j.ops.close = func(f *os.File) error {
				if e := f.Close(); e != nil {
					t.Fatal(e)
				}
				stop()
				return nil
			}
		case "directory-synced":
			j.ops.directory = func(root *os.Root) error {
				if e := securefs.SyncDirectory(root); e != nil {
					t.Fatal(e)
				}
				stop()
				return nil
			}
		}
		l := retirementTestLocator()
		if e := j.appendNativeStart(v2TestParent(), &l); e != nil {
			t.Fatal(e)
		}
		if stage != "published" {
			t.Fatal("boundary did not execute")
		}
		stop()
		return
	}
	for _, stage := range []string{"before-open", "created", "partial", "complete-unsynced", "file-synced", "file-closed", "directory-synced", "published"} {
		t.Run(stage, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if InitRuntimeState(dir) != nil {
				t.Fatal("fixture")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestV2NativeStartProcessDeathBoundaries$")
			cmd.Env = []string{"ANV_V2_NATIVE_START_HELPER=" + stage, "ANV_V2_NATIVE_START_STATE=" + dir}
			for _, name := range []string{"PATH", "SystemRoot", "TEMP", "TMP"} {
				if value := os.Getenv(name); value != "" {
					cmd.Env = append(cmd.Env, name+"="+value)
				}
			}
			in, e := cmd.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			defer in.Close()
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e := cmd.Start(); e != nil {
				t.Fatal(e)
			}
			joined := false
			defer func() {
				if !joined {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			line, e := bufio.NewReader(out).ReadString('\n')
			if e != nil || line != "native-start-stop-"+stage+"\n" {
				t.Fatal("boundary readiness", line, e)
			}
			if j, e := loadV2Journal(dir, v2TestBinding()); e == nil {
				j.close()
				t.Fatal("active native writer lease admitted")
			}
			if e := cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e := cmd.Wait(); e == nil {
				t.Fatal("killed helper returned success")
			}
			joined = true
			j, e := loadV2Journal(dir, v2TestBinding())
			if stage == "created" || stage == "partial" {
				if e == nil {
					j.close()
					t.Fatal("incomplete native ACK admitted")
				}
				if _, e := os.Stat(filepath.Join(dir, journalTestTX+".podman-v2.006.json")); e != nil {
					t.Fatal("partial record discarded", e)
				}
				return
			}
			if e != nil {
				t.Fatal("native lease death/reopen", e)
			}
			defer j.close()
			if !j.recovered {
				t.Fatal("reopened writer resumed")
			}
			proof, proofErr := j.recordedRetirement()
			if stage == "before-open" {
				if proofErr == nil || j.state.phase != "starting" || j.state.parent != nil {
					t.Fatal("missing first custody promoted")
				}
			} else if proofErr != nil || proof.CID != retirementTestLocator().CID {
				t.Fatal("complete surviving metadata bytes lost", proofErr)
			}
			// Complete bytes may survive even though append never returned. This
			// is metadata only, never successful publication/Work/barrier proof.
			if j.appendNativeStart(v2TestParent(), &proof) == nil || j.append("exec-begin", "", nil) == nil {
				t.Fatal("recovered boundary resumed Work")
			}
		})
	}
}
