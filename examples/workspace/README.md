# Offline coding workspace example

This image provides real shell/editing utilities and Go, not a named or online
AI integration. Build/review it on a Linux Docker host that supports pausing
containers. Runtime is always offline. Do not put project files, credentials,
home directories or signing material into the image build context.

```sh
docker build --tag anv-work-tools examples/workspace
docker image inspect anv-work-tools --format '{{.Id}}'
```

Review the immutable ID, then use it (not the tag):

```sh
GO=/path/to/go1.27.4/bin/go bash scripts/demo-workspace.sh sha256:YOUR_REVIEWED_ID
```

The demo creates synthetic Go source and a test that initially fails, stages only
those files, streams editing/testing commands into the private container and
writes a reviewable patch. Originals and the patch are retained in its printed
demo directory. ANV does not apply patches. Image acquisition requires owner
network access; the actual workspace gets no network or inherited host env.

To use an actual offline coding tool, bake that tool and all its dependencies
into an owner-reviewed image with /bin/sleep and POSIX /bin/tar, and replace the
program arguments with its absolute command. Input/output are streams, without
a pseudo-TTY or job control. Finish/EOF saves a validated patch; Ctrl+C aborts
and cleans up without saving one. No model/API/project key is supplied by ANV.
The fixed resource budget may not fit large local models. Named online profiles
and macOS guard remain unsupported/unverified.

Only selected existing UTF-8 text files can be exported. Build caches and other
scratch output are ignored. Added/deleted files, links, binary output and changed
literal .anv values are refused. Source selection is owner review, not automatic
secret detection. An unrestricted host agent still sees retained host originals.
