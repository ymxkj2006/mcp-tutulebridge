//go:build !gui

package main

// CLI-only build (no Wails): double-click falls back to panel in browser.
func runGUI() error { return runUp(true) }
