//go:build !linux

package main

func disableDumpable() error { return nil }
