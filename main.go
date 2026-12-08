package main

/*
#cgo CFLAGS: -I.
#cgo LDFLAGS: -L. -lse_darwin -framework Security -framework LocalAuthentication -framework Foundation
#include <stdlib.h>
#include "se_bridge.h"
*/
import "C"

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"
)

const (
	keychainService = "com.yetone.magpie.se-poc.vault"
	keychainAccount = "mlkem1024-v1"
)

type sealedEnvelope struct {
	MagpieSealed int    `json:"magpieSealed"`
	Nonce        string `json:"nonce"`
	Data         string `json:"data"`
}

func seAvailable() bool {
	return C.magpie_se_is_available() == 1
}

func seCreateAndStore() ([32]byte, error) {
	var key [32]byte
	var errBuf [512]C.char
	svc := C.CString(keychainService)
	defer C.free(unsafe.Pointer(svc))
	acct := C.CString(keychainAccount)
	defer C.free(unsafe.Pointer(acct))

	rc := C.magpie_se_create_and_store(
		svc, acct,
		(*C.uint8_t)(unsafe.Pointer(&key[0])),
		&errBuf[0], C.size_t(len(errBuf)),
	)
	if rc != 0 {
		return [32]byte{}, fmt.Errorf("create_and_store rc=%d: %s", int(rc), C.GoString(&errBuf[0]))
	}
	return key, nil
}

func seLoadAndDecapsulate() ([32]byte, int, error) {
	var key [32]byte
	var recLen C.size_t
	var errBuf [512]C.char
	svc := C.CString(keychainService)
	defer C.free(unsafe.Pointer(svc))
	acct := C.CString(keychainAccount)
	defer C.free(unsafe.Pointer(acct))

	rc := C.magpie_se_load_and_decapsulate(
		svc, acct,
		(*C.uint8_t)(unsafe.Pointer(&key[0])),
		&recLen,
		&errBuf[0], C.size_t(len(errBuf)),
	)
	if rc != 0 {
		return [32]byte{}, 0, fmt.Errorf("load_and_decapsulate rc=%d: %s", int(rc), C.GoString(&errBuf[0]))
	}
	return key, int(recLen), nil
}

func seDelete() error {
	var errBuf [512]C.char
	svc := C.CString(keychainService)
	defer C.free(unsafe.Pointer(svc))
	acct := C.CString(keychainAccount)
	defer C.free(unsafe.Pointer(acct))

	rc := C.magpie_se_delete_item(svc, acct, &errBuf[0], C.size_t(len(errBuf)))
	if rc != 0 {
		return fmt.Errorf("delete_item rc=%d: %s", int(rc), C.GoString(&errBuf[0]))
	}
	return nil
}

func logicalAAD(filename string) []byte {
	base := filepath.Base(filename)
	base = strings.TrimSuffix(base, ".bak")
	return []byte(base)
}

func sealBytes(key [32]byte, logicalName string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, logicalAAD(logicalName))
	env := sealedEnvelope{
		MagpieSealed: 1,
		Nonce:        base64.StdEncoding.EncodeToString(nonce),
		Data:         base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func isSealed(raw []byte) bool {
	var probe struct {
		MagpieSealed int `json:"magpieSealed"`
	}
	return json.Unmarshal(raw, &probe) == nil && probe.MagpieSealed == 1
}

func openBytes(key [32]byte, logicalName string, raw []byte) ([]byte, error) {
	var env sealedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	if env.MagpieSealed != 1 {
		return nil, errors.New("not a magpieSealed=1 envelope")
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Data)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, logicalAAD(logicalName))
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

func keyFingerprint(k [32]byte) string {
	sum := sha256.Sum256(k[:])
	return hex.EncodeToString(sum[:8])
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <status|on|read|probe|off> [dir]\n", os.Args[0])
		os.Exit(2)
	}
	cmd := os.Args[1]
	switch cmd {
	case "status":
		fmt.Printf("argv0=%s se_available=%v\n", os.Args[0], seAvailable())

	case "on":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: on <dir>")
			os.Exit(2)
		}
		dir := os.Args[2]
		t0 := time.Now()
		createdKey, err := seCreateAndStore()
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL create: %v\n", err)
			os.Exit(1)
		}
		// Preflight load + decapsulate before touching files.
		loadedKey, recLen, err := seLoadAndDecapsulate()
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL preflight decapsulate: %v\n", err)
			os.Exit(1)
		}
		if createdKey != loadedKey {
			fmt.Fprintln(os.Stderr, "FAIL key mismatch between encapsulate and decapsulate")
			os.Exit(1)
		}
		for _, fn := range []string{"providers.json", "providers.json.bak"} {
			p := filepath.Join(dir, fn)
			raw, err := os.ReadFile(p)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL read %s: %v\n", fn, err)
				os.Exit(1)
			}
			if isSealed(raw) {
				continue
			}
			sealed, err := sealBytes(loadedKey, fn, raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL seal %s: %v\n", fn, err)
				os.Exit(1)
			}
			if err := writeAtomic(p, sealed); err != nil {
				fmt.Fprintf(os.Stderr, "FAIL write %s: %v\n", fn, err)
				os.Exit(1)
			}
		}
		fmt.Printf("OK vault ON (elapsed=%s, keychain_record_bytes=%d, key_sha256_prefix=%s)\n",
			time.Since(t0).Round(100*time.Microsecond), recLen, keyFingerprint(loadedKey))

	case "read":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: read <file>")
			os.Exit(2)
		}
		target := os.Args[2]
		raw, err := os.ReadFile(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL read file: %v\n", err)
			os.Exit(1)
		}
		if !isSealed(raw) {
			fmt.Fprintf(os.Stderr, "FAIL expected sealed file, got plaintext\n")
			os.Exit(1)
		}
		t0 := time.Now()
		key, recLen, err := seLoadAndDecapsulate()
		if err != nil {
			// Fail closed! Never treat unreadable sealed file as empty.
			fmt.Fprintf(os.Stderr, "LOCKED fail-closed (%v)\n", err)
			os.Exit(1)
		}
		plain, err := openBytes(key, target, raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL decrypt %s: %v\n", filepath.Base(target), err)
			os.Exit(1)
		}
		fmt.Printf("OK decrypted %s in %s (record=%dB, key_sha256_prefix=%s): %s\n",
			filepath.Base(target), time.Since(t0).Round(100*time.Microsecond), recLen,
			keyFingerprint(key), bytes.TrimSpace(plain))

	case "probe":
		key, recLen, err := seLoadAndDecapsulate()
		if err != nil {
			fmt.Printf("DENIED (%v)\n", err)
			os.Exit(1)
		}
		fmt.Printf("ALLOWED (record=%dB, key_sha256_prefix=%s)\n", recLen, keyFingerprint(key))

	case "off":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: off <dir>")
			os.Exit(2)
		}
		dir := os.Args[2]
		key, _, err := seLoadAndDecapsulate()
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL unlock before off: %v\n", err)
			os.Exit(1)
		}
		for _, fn := range []string{"providers.json", "providers.json.bak"} {
			p := filepath.Join(dir, fn)
			raw, err := os.ReadFile(p)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL read %s: %v\n", fn, err)
				os.Exit(1)
			}
			if !isSealed(raw) {
				continue
			}
			plain, err := openBytes(key, fn, raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL decrypt %s: %v\n", fn, err)
				os.Exit(1)
			}
			if err := writeAtomic(p, plain); err != nil {
				fmt.Fprintf(os.Stderr, "FAIL write %s: %v\n", fn, err)
				os.Exit(1)
			}
		}
		if err := seDelete(); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL delete keychain item: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK vault OFF (files restored to plaintext and Keychain item deleted)")

	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		os.Exit(2)
	}
}
