//go:build gui && !windows

package main

func wakeExistingWindow() bool { return false }

func showErrorBox(msg string) {}
