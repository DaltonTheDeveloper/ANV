package guard

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
)

func listedDockerContainer(ctx context.Context, c runtimeClient, j *workJournal) (string, error) {
	filter := "name=^/anv-" + j.intent.Transaction + "$"
	b, e := dockerOutput(ctx, c, "container", "ls", "--all", "--no-trunc", "--filter="+filter, "--format={{.ID}}")
	if e != nil {
		return "", Err
	}
	id := strings.TrimSpace(string(b))
	if id != "" && (!regexpContainerID(id) || j.cid != "" && id != j.cid) {
		return "", Err
	}
	if j.cid != "" {
		known, e := dockerOutput(ctx, c, "container", "ls", "--all", "--no-trunc", "--filter=id="+j.cid, "--format={{.ID}}")
		actual := strings.TrimSpace(string(known))
		if e != nil || actual != "" && actual != j.cid || id != "" && id != actual {
			return "", Err
		}
		return actual, nil
	}
	return id, nil
}

func listedDockerVolume(ctx context.Context, c runtimeClient, transaction string) (bool, error) {
	name := "anv-work-" + transaction
	b, e := dockerOutput(ctx, c, "volume", "ls", "--filter=name=^"+name+"$", "--format={{.Name}}")
	if e != nil {
		return false, Err
	}
	s := strings.TrimSpace(string(b))
	if s != "" && s != name {
		return false, Err
	}
	return s == name, nil
}

func recoveryEngine(ctx context.Context, c runtimeClient, j *workJournal) bool {
	actual, e := dockerEngine(ctx, c)
	return e == nil && actual == j.intent.Engine && j.current()
}

func recoveryContainer(ctx context.Context, c runtimeClient, j *workJournal, id string) (bool, error) {
	b, e := dockerOutput(ctx, c, "inspect", "--type=container", id)
	// Share only the bounded duplicate-key JSON tokenizer. The Docker recovery
	// schema below is explicit and distinct from Podman's inspection adapter.
	if _, strictErr := podmanJSON(b); e != nil || strictErr != nil {
		return false, Err
	}
	var values []struct {
		ID     string `json:"Id"`
		Name   string
		Image  string
		Config struct{ Labels map[string]string }
		State  struct{ Paused *bool }
	}
	if e != nil || json.Unmarshal(b, &values) != nil || len(values) != 1 {
		return false, Err
	}
	v := values[0]
	if v.ID != id || !regexpContainerID(id) || j.cid != "" && id != j.cid || v.Name != "/anv-"+j.intent.Transaction || v.Image != j.intent.Image || v.Config.Labels["org.anv.run"] != j.intent.Transaction || v.State.Paused == nil {
		return false, Err
	}
	return *v.State.Paused, nil
}

func journalAbsent(ctx context.Context, c runtimeClient, j *workJournal) bool {
	if j.cid == "" || j.volumePath == "" || !recoveryEngine(ctx, c, j) {
		return false
	}
	id, e := listedDockerContainer(ctx, c, j)
	if e != nil || id != "" {
		return false
	}
	present, e := listedDockerVolume(ctx, c, j.intent.Transaction)
	return e == nil && !present
}

// RecoverWorkspace never starts a new session or exports a patch. A paused
// orphan may briefly resume its existing processes while it is being removed.
// The retained private
// journal/lease and responsive, unchanged trusted Docker engine are prerequisites.
// Unknown create outcome with no observable container remains unresolved.
func RecoverWorkspace(ctx context.Context, directory, transaction string) error {
	if runtime.GOOS != "linux" {
		return Err
	}
	j, e := loadWorkJournal(directory, transaction)
	if e != nil {
		return workRefused("private recovery record or active transaction")
	}
	defer j.close()
	config, e := os.MkdirTemp("", "anv-recovery-client-")
	if e != nil {
		return Err
	}
	defer os.RemoveAll(config)
	return recoverWorkspace(ctx, newDockerClient(config), j)
}

func recoverWorkspace(ctx context.Context, c runtimeClient, j *workJournal) error {
	if !recoveryEngine(ctx, c, j) {
		return workRefused("recovery engine identity")
	}
	id, e := listedDockerContainer(ctx, c, j)
	if e != nil {
		return workRefused("recovery container status")
	}
	if id == "" && j.cid == "" {
		return workRefused("interrupted create identity unresolved; record retained")
	}
	// Validate any existing volume before the first destructive operation. A
	// changed/missing durable path refuses without stopping a container.
	if j.volumePath == "" {
		return workRefused("recovery memory identity unresolved; record retained")
	}
	present, e := listedDockerVolume(ctx, c, j.intent.Transaction)
	if e != nil {
		return workRefused("recovery volume status")
	}
	if present {
		p, e := c.volume(ctx, "anv-work-"+j.intent.Transaction, j.intent.Transaction)
		if e != nil || p != j.volumePath {
			return workRefused("recovery memory ownership")
		}
	}
	if id != "" {
		paused, e := recoveryContainer(ctx, c, j, id)
		if e != nil || !recoveryEngine(ctx, c, j) {
			return workRefused("recovery ownership")
		}
		if j.cid == "" && j.container(id) != nil {
			return workRefused("recovery identity durability")
		}
		if paused && c.command(ctx, "unpause", id).Run() != nil {
			return workRefused("recovery unfreeze")
		}
		if !recoveryEngine(ctx, c, j) {
			return workRefused("recovery engine identity")
		}
		if c.command(ctx, "rm", "--force", id).Run() != nil {
			return workRefused("recovery container removal")
		}
	}
	// Confirm the exact container is absent before touching its memory volume.
	id, e = listedDockerContainer(ctx, c, j)
	if e != nil || id != "" || !recoveryEngine(ctx, c, j) {
		return workRefused("recovery container absence")
	}
	present, e = listedDockerVolume(ctx, c, j.intent.Transaction)
	if e != nil {
		return workRefused("recovery volume status")
	}
	if present {
		name := "anv-work-" + j.intent.Transaction
		p, e := c.volume(ctx, name, j.intent.Transaction)
		if e != nil || j.volumePath == "" || p != j.volumePath || !recoveryEngine(ctx, c, j) {
			return workRefused("recovery memory ownership")
		}
		if c.command(ctx, "volume", "rm", name).Run() != nil {
			return workRefused("recovery volume removal")
		}
	}
	if !journalAbsent(ctx, c, j) || j.done() != nil {
		return workRefused("recovery absence or durability")
	}
	return nil
}
