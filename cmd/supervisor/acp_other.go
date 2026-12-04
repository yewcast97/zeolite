//go:build !linux

package main

import "io"

func watchInputHangup(io.Reader, <-chan struct{}, func()) {}
