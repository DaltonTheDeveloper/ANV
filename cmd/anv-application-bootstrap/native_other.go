//go:build !linux

package main

import (
	"context"
	"errors"

	"github.com/DaltonTheDeveloper/ANV/internal/applicationapproval"
)

var errRefused = errors.New("image application bootstrap refused")

type nativeState struct{}

func newNativeState() (*nativeState, error)                            { return nil, errRefused }
func (*nativeState) admit(applicationapproval.BootstrapRequest) error  { return errRefused }
func (*nativeState) execute(context.Context, []string, []string) error { return errRefused }
func (*nativeState) close() error                                      { return nil }
