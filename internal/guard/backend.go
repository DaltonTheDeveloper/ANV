package guard

import (
	"context"
	"encoding/json"
	"os/exec"
)

// runtimeClient is a closed backend interface. Implementations must validate
// their own actual inspect schema and image policy. It travels explicitly with
// a transaction, including cleanup's independent background contexts.
// Only the existing Docker implementation is admitted for production today.
type runtimeClient interface {
	backendName() string
	command(context.Context, ...string) *exec.Cmd
	args(string, []string) ([]string, error)
	workArgs(string, string) ([]string, error)
	validate(context.Context, string, string) error
	inspect(context.Context, string, []string, string, string) error
	volume(context.Context, string, string) (string, error)
}

type dockerClient struct{ executable, config string }

func newDockerClient(config string) runtimeClient {
	return &dockerClient{executable: dockerPath(), config: config}
}
func (d *dockerClient) backendName() string { return "docker" }
func (d *dockerClient) command(ctx context.Context, args ...string) *exec.Cmd {
	a := append([]string{"--config", d.config, "--host=unix:///var/run/docker.sock"}, args...)
	c := exec.CommandContext(ctx, d.executable, a...)
	c.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	return c
}
func (d *dockerClient) args(id string, argv []string) ([]string, error) { return Args(id, argv) }
func (d *dockerClient) workArgs(id, volume string) ([]string, error)    { return workArgs(id, volume) }
func (d *dockerClient) validate(ctx context.Context, id, manifest string) error {
	return validateDockerImage(ctx, d, id, manifest)
}
func (d *dockerClient) inspect(ctx context.Context, id string, secrets []string, volume, mountpoint string) error {
	return inspectDockerProfile(ctx, d, id, secrets, volume, mountpoint)
}
func (d *dockerClient) volume(ctx context.Context, name, transaction string) (string, error) {
	return dockerWorkVolume(ctx, d, name, transaction)
}

// Name lookup is used only to recover an interrupted create. Once inspected,
// cleanup acts on the validated immutable ID, never the mutable name. An ID
// already returned by create must still match the same transaction.
func ownedContainer(ctx context.Context, client runtimeClient, name, transaction, expectedID string) (string, error) {
	b, e := client.command(ctx, "inspect", name).Output()
	if e != nil {
		return "", Err
	}
	var values []struct {
		ID     string `json:"Id"`
		Config struct{ Labels map[string]string }
	}
	if json.Unmarshal(b, &values) != nil || len(values) != 1 {
		return "", Err
	}
	v := values[0]
	if !regexpContainerID(v.ID) || v.Config.Labels["org.anv.run"] != transaction || expectedID != "" && v.ID != expectedID {
		return "", Err
	}
	return v.ID, nil
}
