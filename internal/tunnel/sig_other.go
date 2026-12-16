//go:build !windows

package tunnel

func VerifyNgrokSignature(path string) error { return nil }

func ngrokSignatureStatus(path string) (string, error) {
	return "not checked on this OS", nil
}
