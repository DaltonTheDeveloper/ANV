//go:build !linux && !darwin && !windows

package main

import (
	"github.com/DaltonTheDeveloper/ANV/internal/stage"
	"io"
)

func openAgentAuthPipe(io.Reader) (agentAuthPipe, error) { return nil, stage.Err }
