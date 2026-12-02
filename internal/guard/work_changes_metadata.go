package guard

import (
	"encoding/json"
	"path"
	"strconv"
	"strings"
)

func dockerChangesPID(raw []byte, cid, transaction, image, volume, mountpoint string, paused bool) (int, error) {
	if !regexpContainerID(cid) || !imageID.MatchString(image) || !validWorkVolumeName(volume) || volume != "anv-work-"+transaction ||
		mountpoint != "/var/lib/docker/volumes/"+volume+"/_data" || len(raw) > 131072 ||
		validateDockerInspection(raw, nil, volume, mountpoint) != nil {
		return 0, Err
	}
	var rows []struct {
		ID, Image string
		Config    struct{ Labels map[string]string }
		State     struct {
			Running, Paused, Restarting, OOMKilled, Dead *bool
			Pid                                          *int
			Error                                        *string
		}
	}
	if json.Unmarshal(raw, &rows) != nil || len(rows) != 1 {
		return 0, Err
	}
	r := rows[0]
	s := r.State
	if r.ID != cid || r.Image != image || r.Config.Labels["org.anv.run"] != transaction || s.Pid == nil || *s.Pid < 1 ||
		s.Running == nil || !*s.Running || s.Paused == nil || *s.Paused != paused || s.Restarting == nil || *s.Restarting ||
		s.OOMKilled == nil || *s.OOMKilled || s.Dead == nil || *s.Dead || s.Error == nil || *s.Error != "" {
		return 0, Err
	}
	return *s.Pid, nil
}

// Docker's two admitted native default cgroup layouts remain separate from the
// unchanged libpod parser. A backend string cannot select a looser policy.
func dockerChangesCgroup(raw []byte, cid string) (string, error) {
	if !regexpContainerID(cid) || len(raw) > 4096 {
		return "", Err
	}
	s := strings.TrimSuffix(string(raw), "\n")
	for _, p := range []string{"/docker/" + cid, "/system.slice/docker-" + cid + ".scope"} {
		if s == "0::"+p {
			return p, nil
		}
	}
	return "", Err
}

type changesMount struct {
	ID          uint64
	Device      string
	Propagation string
}

func dockerChangesListener(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return "", Err
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) < 2 || strings.Join(strings.Fields(lines[0]), " ") != "Num RefCount Protocol Flags Type St Inode Path" {
		return "", Err
	}
	var found string
	for _, line := range lines[1:] {
		fields := make([]string, 0, 7)
		offset := 0
		for len(fields) < 7 {
			for offset < len(line) && (line[offset] == ' ' || line[offset] == '\t') {
				offset++
			}
			start := offset
			for offset < len(line) && line[offset] != ' ' && line[offset] != '\t' {
				offset++
			}
			if start == offset {
				return "", Err
			}
			fields = append(fields, line[start:offset])
		}
		name := ""
		if offset < len(line) {
			// proc adds one separator after the inode. Preserve any spaces
			// belonging to the pathname; never trim an unrelated name into
			// the protected Docker socket spelling.
			if line[offset] != ' ' {
				return "", Err
			}
			name = line[offset+1:]
		}
		if len(fields) != 7 {
			return "", Err
		}
		if name != "/run/docker.sock" && name != "/var/run/docker.sock" {
			continue
		}
		if fields[3] == "00000000" {
			continue // accepted/connected sockets have no listening authority
		}
		inode, e := strconv.ParseUint(fields[6], 10, 64)
		if e != nil || inode == 0 || strconv.FormatUint(inode, 10) != fields[6] || found != "" || fields[2] != "00000000" ||
			fields[3] != "00010000" || fields[4] != "0001" || fields[5] != "01" {
			return "", Err
		}
		found = fields[6]
	}
	if found == "" {
		return "", Err
	}
	return found, nil
}

// Only the required mount is interpreted. Other namespace mounts keep the
// existing Docker inspect/profile policy; no Podman incidental allowlist changes.
func dockerChangesMount(raw []byte, destination, device string, guest bool) (changesMount, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || destination == "" || path.Clean(destination) != destination || !strings.HasPrefix(destination, "/") {
		return changesMount{}, Err
	}
	var result changesMount
	roots := 0
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(l) < 6 || len(r) != 3 {
			return changesMount{}, Err
		}
		if guest && l[4] == "/" {
			options, e := kernelOptions(l[5])
			_, ro := options["ro"]
			_, rw := options["rw"]
			if e != nil || !ro || rw {
				return changesMount{}, Err
			}
			roots++
		}
		if strings.HasPrefix(l[4], destination+"/") {
			return changesMount{}, Err
		}
		if l[4] != destination {
			continue
		}
		if result.ID != 0 || l[3] != "/" || l[2] != device || r[0] != "tmpfs" || r[1] != "tmpfs" || guest && len(l) != 6 {
			return changesMount{}, Err
		}
		seenTags := map[string]bool{}
		for _, tag := range l[6:] {
			kind, value, ok := strings.Cut(tag, ":")
			if tag != "unbindable" {
				n, e := strconv.ParseUint(value, 10, 64)
				if !ok || e != nil || n == 0 || kind != "shared" && kind != "master" && kind != "propagate_from" {
					return changesMount{}, Err
				}
			}
			if seenTags[kind] {
				return changesMount{}, Err
			}
			seenTags[kind] = true
		}
		id, e := strconv.ParseUint(l[0], 10, 64)
		if e != nil || id == 0 {
			return changesMount{}, Err
		}
		options, e := kernelOptions(l[5])
		if e != nil {
			return changesMount{}, Err
		}
		for _, flag := range []string{"rw", "nosuid", "nodev"} {
			if _, ok := options[flag]; !ok {
				return changesMount{}, Err
			}
		}
		if _, ok := options["ro"]; ok {
			return changesMount{}, Err
		}
		if _, ok := options["noexec"]; ok {
			return changesMount{}, Err
		}
		super, e := kernelOptions(r[2])
		mode, me := strconv.ParseUint(super["mode"], 8, 32)
		if e != nil || me != nil || mode != 0700 || super["uid"] != "65534" || super["gid"] != "65534" ||
			(super["size"] != "131072k" && super["size"] != "128m" && super["size"] != "134217728") {
			return changesMount{}, Err
		}
		result = changesMount{ID: id, Device: device, Propagation: strings.Join(l[6:], " ")}
	}
	if result.ID == 0 || guest && roots != 1 {
		return changesMount{}, Err
	}
	return result, nil
}
