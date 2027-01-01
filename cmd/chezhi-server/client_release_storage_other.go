//go:build !linux

package main

func releaseFilesystemWritable(string) bool { return false }
