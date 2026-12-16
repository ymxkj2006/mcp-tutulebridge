//go:build !windows

package config

import "fmt"

func seal(string) (string, error)   { return "", fmt.Errorf("DPAPI is only available on Windows") }
func unseal(string) (string, error) { return "", fmt.Errorf("DPAPI is only available on Windows") }
