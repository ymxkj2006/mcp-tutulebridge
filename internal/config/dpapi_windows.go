//go:build windows

package config

import (
	"encoding/base64"
	"fmt"
	"golang.org/x/sys/windows"
	"runtime"
	"unsafe"
)

func transform(input []byte, protect bool) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("令牌不能为空")
	}
	in := windows.DataBlob{Size: uint32(len(input)), Data: &input[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, windows.StringToUTF16Ptr("Tutulebridge credentials"), nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	runtime.KeepAlive(input)
	if err != nil {
		return nil, fmt.Errorf("Windows 用户凭据加解密失败；请使用原 Windows 用户：%w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	raw := unsafe.Slice(out.Data, out.Size)
	result := append([]byte(nil), raw...)
	clear(raw)
	return result, nil
}
func seal(text string) (string, error) {
	raw := []byte(text)
	defer clear(raw)
	b, e := transform(raw, true)
	if e != nil {
		return "", e
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
func unseal(text string) (string, error) {
	if text == "" {
		return "", nil
	}
	b, e := base64.StdEncoding.DecodeString(text)
	if e != nil {
		return "", fmt.Errorf("密文格式无效")
	}
	raw, e := transform(b, false)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	return string(raw), nil
}
